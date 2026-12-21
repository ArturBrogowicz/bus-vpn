"""The command line: `busvpn server --config FILE` and `busvpn client --config FILE`."""

import argparse
import getpass
import logging
import ssl
import sys
from pathlib import Path

from busvpn.client import end_on_signal, run_client
from busvpn.config import ClientConfig, ConfigError, load_client_config, load_server_config
from busvpn.link import LinkClosed
from busvpn.routes import RouteError
from busvpn.server import serve
from busvpn.tls import PassphraseNeeded, TlsSetupError, client_context
from busvpn.tun import TunError

# Exit codes of `busvpn client`. 0 is a stop by Ctrl+C or SIGTERM, 1 and 2 are as for the server.
EXIT_CAN_RETRY = 3  # the first attempt failed, but not because the server said no (D32)
EXIT_FINAL = 4  # the real server said no: see LinkClosed.final

_CLIENT_EXIT_CODES = """\
what the client does when the connection breaks: once it has been connected, it keeps its
device and routes and connects again by itself (after 1, 2, 4, 8, 16, then every 30 s). Only
Ctrl+C, SIGTERM, a change of the routes or rules, or an answer of the server that will not
change ends it.

exit codes:
  0  stopped by Ctrl+C or SIGTERM
  1  another failure, for example the TUN device cannot be opened, or a route or a policy
     rule of this machine would send private traffic around the VPN (also one that appears
     while the client runs: it ends at once, and the traffic is not protected after that)
  2  a configuration, certificate or key file is wrong, or the passphrase
  3  the first attempt to connect failed, and the server did not say no: not reachable, no
     answer in time, connection lost, TLS error or alert in the handshake (anybody on the
     network can forge those, so the message says what arrived, not who sent it), the
     certificate of the server was refused by this side, server shutting down
  4  the server itself said no, after the TLS handshake: it refused our certificate, it is
     busy (at the first attempt only: once the client has been connected, "busy" means that
     another client took its place, and the client tries again), it replaced this connection
     by a newer one of the same certificate, it reported a protocol error, or it offers
     another tunnel than the configured one (also after a reconnect, then the client must
     be started again)

after the client has been connected, every end (also exit code 0) says that the tunnel is
gone: the traffic for the private networks is then not protected, it leaves unencrypted by
the default route
"""


def main(argv: list[str] | None = None) -> int:
    """Run the program and return its exit code.

    0 after a clean stop, 1 for any other failure (TUN device, routes, address in use), 2 for a
    configuration or TLS file problem (also a wrong passphrase). A client also returns 3 when its
    first attempt failed for a reason that is not an answer of the server, and 4 when the real
    server said no (D32), at the first attempt or after any number of reconnects.
    """
    parser = argparse.ArgumentParser(prog="busvpn", description="VPN over mutual TLS 1.3")
    parser.add_argument(
        "-v",
        "--verbose",
        action="store_true",
        help="log every dropped packet and every check of the routes",
    )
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
        # From the first line on, a signal must end whatever the program is doing, also at the
        # passphrase question, and also when SIGINT was inherited as ignored (a background job).
        end_on_signal()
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
