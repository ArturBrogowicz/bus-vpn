"""The configuration files of server and client (TOML), read once at start.

A mistake in this file must stop the program with a message that names the file and the key,
and never be ignored: a misspelled key would otherwise leave a setting at its default without
anybody noticing. So unknown keys, missing keys and impossible values are all errors.
Checks that exist already are reused: Welcome knows which tunnel addresses and MTUs are valid.
"""

import re
import tomllib
from collections.abc import Callable
from dataclasses import dataclass
from ipaddress import IPv4Address, IPv4Interface, IPv4Network
from pathlib import Path
from typing import Any

from busvpn.framing import MAX_MTU, MAX_PREFIX, MIN_MTU, MIN_PREFIX, Welcome


class ConfigError(Exception):
    """The configuration file is unusable. The message names the file and the key."""


@dataclass(frozen=True)
class ServerConfig:
    listen: IPv4Address
    port: int
    tun: str  # name of the TUN device
    welcome: Welcome  # what every client is told: its address, the server's, the MTU
    lan: tuple[IPv4Network, ...]  # networks behind the server that a client may reach
    ca: Path
    cert: Path
    key: Path
    crl: Path

    @property
    def server_interface(self) -> IPv4Interface:
        """The server's own address on the TUN device, with the prefix of the tunnel."""
        return IPv4Interface((self.welcome.server, self.welcome.address.network.prefixlen))


@dataclass(frozen=True)
class ClientConfig:
    server: IPv4Address  # the address to connect to
    port: int
    server_name: str  # the name that the server's certificate must carry (D28)
    tunnel: IPv4Network  # the tunnel subnet that the server must announce in WELCOME
    lan: tuple[IPv4Network, ...]  # networks behind the server, the only others we talk to
    tun: str  # name of the TUN device
    ca: Path
    cert: Path
    key: Path


# ---- one parser per kind of value; each raises ValueError with the problem ----------------


def _text(value: object) -> str:
    if not isinstance(value, str) or not value:
        raise ValueError("must be a non-empty string")
    return value


def _whole_number(low: int, high: int) -> Callable[[object], int]:
    def parse(value: object) -> int:
        # bool is a subclass of int, and "port = true" is not a port.
        if not isinstance(value, int) or isinstance(value, bool) or not low <= value <= high:
            raise ValueError(f"must be a whole number from {low} to {high}")
        return value

    return parse


def _ipv4[T](make: Callable[[str], T], what: str) -> Callable[[object], T]:
    """A parser for an IPv4 value. The message says "IPv4" because an IPv6 address (D29) would
    otherwise get the unhelpful "Expected 4 octets"."""

    def parse(value: object) -> T:
        try:
            return make(_text(value))
        except ValueError as exc:
            raise ValueError(f"not an IPv4 {what}: {exc}") from exc

    return parse


_address = _ipv4(IPv4Address, "address")
_interface = _ipv4(IPv4Interface, "address with a prefix length, like 10.10.10.1/24")
_network = _ipv4(IPv4Network, "network")  # an address with host bits set is an error


def _networks(value: object) -> tuple[IPv4Network, ...]:
    if not isinstance(value, list):
        raise ValueError('must be a list of networks, for example ["10.10.20.0/24"]')
    return tuple(_network(item) for item in value)


def _device_name(value: object) -> str:
    name = _text(value)
    # The kernel allows 15 characters. A "/" or a space would be taken for something else.
    if not re.fullmatch(r"[A-Za-z0-9_.-]{1,15}", name):
        raise ValueError("must be 1 to 15 characters from A-Z a-z 0-9 . _ -")
    return name


def _hostname(value: object) -> str:
    name = _text(value)
    # Letters, digits, hyphens and dots, as in a DNS name. Not an address: the certificate has
    # the server's name as a DNS entry (D28).
    if not re.fullmatch(r"[A-Za-z0-9]([A-Za-z0-9.-]{0,251}[A-Za-z0-9])?", name):
        raise ValueError("must be a DNS name such as vpn.bus.lab")
    return name


_REQUIRED = object()
_Keys = dict[str, tuple[Callable[[object], Any], object]]

# key: (parser, default). The file may hold these keys and no others.
_SERVER_KEYS: _Keys = {
    "listen": (_address, _REQUIRED),
    "port": (_whole_number(1, 65535), 8443),
    "tun": (_device_name, "tun0"),
    "server_address": (_interface, _REQUIRED),  # with prefix, for example 10.10.10.1/24
    "client_address": (_address, _REQUIRED),
    "mtu": (_whole_number(MIN_MTU, MAX_MTU), 1400),
    "lan": (_networks, _REQUIRED),
    "ca": (_text, _REQUIRED),
    "cert": (_text, _REQUIRED),
    "key": (_text, _REQUIRED),
    "crl": (_text, _REQUIRED),
}


def load_server_config(path: Path) -> ServerConfig:
    """Read and check the file. Relative file names are relative to the file itself."""
    values = _read_values(path, _SERVER_KEYS)
    tunnel = values["server_address"]
    try:
        welcome = Welcome(
            IPv4Interface((values["client_address"], tunnel.network.prefixlen)),
            tunnel.ip,
            values["mtu"],
        )
    except ValueError as exc:
        raise ConfigError(f"{path}: server_address, client_address, mtu: {exc}") from exc
    for network in values["lan"]:
        if network.overlaps(tunnel.network):
            # The kernel would answer for it on tun0 instead of forwarding it to the LAN.
            raise ConfigError(
                f"{path}: lan: {network} overlaps the tunnel network {tunnel.network}"
            )

    def file(key: str) -> Path:
        return path.parent / str(values[key])  # an absolute name stays as it is

    return ServerConfig(
        values["listen"],
        values["port"],
        values["tun"],
        welcome,
        values["lan"],
        ca=file("ca"),
        cert=file("cert"),
        key=file("key"),
        crl=file("crl"),
    )


# cert and key may also come from the command line, so the file does not have to have them.
_CLIENT_KEYS: _Keys = {
    "server": (_address, _REQUIRED),
    "port": (_whole_number(1, 65535), 8443),
    "server_name": (_hostname, _REQUIRED),
    "tunnel": (_network, _REQUIRED),
    "lan": (_networks, _REQUIRED),
    "tun": (_device_name, "tun0"),
    "ca": (_text, _REQUIRED),
    "cert": (_text, None),
    "key": (_text, None),
}


def load_client_config(
    path: Path, cert: Path | None = None, key: Path | None = None
) -> ClientConfig:
    """Read and check the file. cert and key are the command line's, which win over the file.

    Relative file names in the file are relative to the file itself; those of the command line
    are relative to the working directory, as the shell has completed them.
    """
    values = _read_values(path, _CLIENT_KEYS)
    server, tunnel, lan = values["server"], values["tunnel"], values["lan"]
    if not MIN_PREFIX <= tunnel.prefixlen <= MAX_PREFIX:
        raise ConfigError(
            f"{path}: tunnel: prefix length {tunnel.prefixlen} is not between "
            f"{MIN_PREFIX} and {MAX_PREFIX}"
        )
    for key_name, networks in (("tunnel", [tunnel]), ("lan", lan)):
        for network in networks:
            if server in network:
                # The packets to the server itself would be routed into the tunnel, which
                # needs the connection to the server: it could never be made.
                raise ConfigError(
                    f"{path}: {key_name}: {network} contains the server's address {server}, "
                    "so the encrypted packets would be routed into the tunnel"
                )
    for network in lan:
        if network.overlaps(tunnel):
            raise ConfigError(f"{path}: lan: {network} overlaps the tunnel network {tunnel}")

    def file(option: Path | None, name: str) -> Path:
        if option is not None:
            return option
        if values[name] is None:
            raise ConfigError(
                f"{path}: missing key {name!r} (or give --{name} on the command line)"
            )
        return path.parent / str(values[name])  # an absolute name stays as it is

    return ClientConfig(
        server,
        values["port"],
        values["server_name"],
        tunnel,
        lan,
        values["tun"],
        ca=path.parent / values["ca"],
        cert=file(cert, "cert"),
        key=file(key, "key"),
    )


def _read_values(path: Path, keys: _Keys) -> dict[str, Any]:
    try:
        raw = tomllib.loads(path.read_text(encoding="utf-8"))
    except OSError as exc:
        raise ConfigError(f"cannot read configuration file {path}: {exc.strerror}") from exc
    except ValueError as exc:  # invalid TOML (tomllib names line and column) or invalid UTF-8
        raise ConfigError(f"{path}: {exc}") from exc
    for key in raw:
        if key not in keys:
            raise ConfigError(f"{path}: unknown key {key!r}. Known keys: {', '.join(keys)}")
    values: dict[str, Any] = {}
    for key, (parse, default) in keys.items():
        if key in raw:
            try:
                values[key] = parse(raw[key])
            except ValueError as exc:
                raise ConfigError(f"{path}: {key}: {exc}") from exc
        elif default is _REQUIRED:
            raise ConfigError(f"{path}: missing key {key!r}")
        else:
            values[key] = default
    return values
