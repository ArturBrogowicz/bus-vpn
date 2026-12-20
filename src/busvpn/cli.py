"""The command line: `busvpn server --config FILE` and `busvpn client --config FILE`."""

import argparse
import getpass
import logging
import signal
import ssl
import sys
from pathlib import Path

from busvpn.client import run_client
from busvpn.config import ClientConfig, ConfigError, load_client_config, load_server_config
from busvpn.link import LinkClosed
from busvpn.routes import RouteError
from busvpn.server import serve
from busvpn.tls import PassphraseNeeded, TlsSetupError, client_context
from busvpn.tun import TunError

# Exit codes of `busvpn client`. 0 is a stop by Ctrl+C or SIGTERM, 1 and 2 are as for the server.
EXIT_CAN_RETRY = 3  # the connection ended and another attempt may work: network, time-out, SHUTDOWN
EXIT_FINAL = 4  # the connection ended and the server will answer the same again: see LinkClosed

_CLIENT_EXIT_CODES = """\
exit codes:
  0  stopped by Ctrl+C or SIGTERM
  1  another failure, for example the TUN device cannot be opened, or a route of this
     machine would send private traffic around the VPN
  2  a configuration, certificate or key file is wrong, or the passphrase
  3  the connection ended, and trying again may help: server not reachable, no answer
     in time, connection lost, server shutting down
  4  the connection ended, and trying again will not help: a certificate was refused (by
     either side), server busy, replaced by a newer connection of the same certificate,
     protocol error, tunnel network different from the configured one
"""


def main(argv: list[str] | None = None) -> int:
    """Run the program and return its exit code.

    0 after a clean stop, 1 for any other failure (TUN device, routes, address in use), 2 for a
    configuration or TLS file problem (also a wrong passphrase). A client also returns 3 when the
    connection ended in a way that a new attempt may cure, and 4 when it will not.
    """
    parser = argparse.ArgumentParser(prog="busvpn", description="VPN over mutual TLS 1.3")
    parser.add_argument("-v", "--verbose", action="store_true", help="log every dropped packet")
    commands = parser.add_subparsers(dest="command", required=True)
    server = commands.add_parser("server", help="run the VPN server")
    server.add_argument("--config", type=Path, required=True, metavar="FILE", help="TOML file")
    client = commands.add_parser(
        "client",
        help="run the VPN client",
        epilog=_CLIENT_EXIT_CODES,
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    client.add_argument("--config", type=Path, required=True, metavar="FILE", help="TOML file")
    client.add_argument(
        "--cert", type=Path, metavar="FILE", help="certificate chain; replaces cert of the file"
    )
    client.add_argument(
        "--key", type=Path, metavar="FILE", help="private key; replaces key of file"
    )
    client.add_argument(
        "--keylog",
        type=Path,
        metavar="FILE",
        help="write the TLS session keys to FILE, for Wireshark. For lab use only: whoever can "
        "read FILE can decrypt the traffic",
    )
    args = parser.parse_args(argv)
    logging.basicConfig(
        level=logging.DEBUG if args.verbose else logging.INFO,
        format="%(asctime)s %(levelname)s %(message)s",
    )
    try:
        if args.command == "server":
            return serve(load_server_config(args.config))
        # Until the client's loop runs, a signal must end whatever the program is doing, at the
        # passphrase question as well as in connect(). SIGINT does it already.
        signal.signal(signal.SIGTERM, signal.default_int_handler)
        config = load_client_config(args.config, args.cert, args.key)
        run_client(config, _client_context(config, args.keylog))
        return 0
    except KeyboardInterrupt:
        print("busvpn: stopped", file=sys.stderr)
        return 0
    except (ConfigError, TlsSetupError) as exc:
        print(f"busvpn: error: {exc}", file=sys.stderr)
        return 2
    except LinkClosed as end:
        print(f"busvpn: error: {end}", file=sys.stderr)
        return EXIT_FINAL if end.final else EXIT_CAN_RETRY
    except (TunError, RouteError, OSError) as exc:
        print(f"busvpn: error: {exc}", file=sys.stderr)
        return 1


def _client_context(config: ClientConfig, keylog: Path | None) -> ssl.SSLContext:
    """The TLS context of the client. An encrypted key gets one question, and only if somebody
    can answer it; a wrong answer is an error, not a second question."""
    try:
        return client_context(config.ca, config.cert, config.key, keylog=keylog)
    except PassphraseNeeded:
        if not sys.stdin.isatty():
            raise TlsSetupError(
                f"private key {config.key} is encrypted and there is no terminal to ask for "
                "the passphrase. Run the client from a terminal"
            ) from None
    try:
        passphrase = getpass.getpass(f"Passphrase for {config.key}: ")
    except EOFError:  # Ctrl+D
        raise TlsSetupError(f"no passphrase was given for the private key {config.key}") from None
    return client_context(config.ca, config.cert, config.key, passphrase, keylog)
