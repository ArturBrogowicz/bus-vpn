"""Unit tests of busvpn.config: a mistake in the file stops the program and names the key.

Each error case changes one line of a valid file, so that the test shows which line was
responsible for the message.
"""

from ipaddress import IPv4Address, IPv4Interface, IPv4Network
from pathlib import Path

import pytest

from busvpn.config import ConfigError, load_client_config, load_server_config
from busvpn.framing import Welcome

# The right-hand sides are TOML text, so that a test can also write a wrong type.
VALID = {
    "listen": '"0.0.0.0"',
    "port": "9443",
    "tun": '"vpn0"',
    "server_address": '"10.10.10.1/24"',
    "client_address": '"10.10.10.2"',
    "mtu": "1300",
    "lan": '["10.10.20.0/24", "192.168.5.0/28"]',
    "ca": '"ca.crt"',
    "cert": '"/etc/busvpn/server.chain.crt"',
    "key": '"keys/server.key"',
    "crl": '"crls.pem"',
}
OPTIONAL = {"port": 8443, "tun": "tun0", "mtu": 1400}
REQUIRED = [key for key in VALID if key not in OPTIONAL]


def write(directory: Path, **changes: str | None) -> Path:
    """Write the valid file with some lines replaced; None leaves a key out."""
    lines = {**VALID, **changes}
    text = "".join(f"{key} = {value}\n" for key, value in lines.items() if value is not None)
    path = directory / "server.toml"
    path.write_text(text)
    return path


def error_of(path: Path) -> str:
    with pytest.raises(ConfigError) as info:
        load_server_config(path)
    return str(info.value)


# ---- a valid file ---------------------------------------------------------------------------


def test_a_valid_file_gives_every_value(tmp_path: Path) -> None:
    config = load_server_config(write(tmp_path))
    assert config.listen == IPv4Address("0.0.0.0")
    assert config.port == 9443
    assert config.tun == "vpn0"
    assert config.welcome == Welcome(
        IPv4Interface("10.10.10.2/24"), IPv4Address("10.10.10.1"), 1300
    )
    assert config.server_interface == IPv4Interface("10.10.10.1/24")
    assert config.lan == (IPv4Network("10.10.20.0/24"), IPv4Network("192.168.5.0/28"))


def test_optional_keys_have_the_documented_defaults(tmp_path: Path) -> None:
    config = load_server_config(write(tmp_path, **dict.fromkeys(OPTIONAL)))
    assert (config.port, config.tun, config.welcome.mtu) == (8443, "tun0", 1400)


def test_relative_file_names_are_relative_to_the_file_not_to_the_working_directory(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    (tmp_path / "etc").mkdir()
    (tmp_path / "elsewhere").mkdir()
    monkeypatch.chdir(tmp_path / "elsewhere")
    config = load_server_config(write(tmp_path / "etc"))
    assert config.ca == tmp_path / "etc" / "ca.crt"
    assert config.key == tmp_path / "etc" / "keys" / "server.key"
    assert config.crl == tmp_path / "etc" / "crls.pem"
    assert config.cert == Path("/etc/busvpn/server.chain.crt")  # an absolute name stays


def test_an_empty_lan_is_allowed_and_means_only_the_server_itself(tmp_path: Path) -> None:
    assert load_server_config(write(tmp_path, lan="[]")).lan == ()


# ---- missing and unknown keys ---------------------------------------------------------------


@pytest.mark.parametrize("key", REQUIRED)
def test_a_missing_required_key_is_named(tmp_path: Path, key: str) -> None:
    message = error_of(write(tmp_path, **{key: None}))
    assert f"missing key '{key}'" in message
    assert str(tmp_path / "server.toml") in message


def test_a_misspelled_key_is_an_error_and_not_ignored(tmp_path: Path) -> None:
    message = error_of(write(tmp_path, prot="8443"))  # a typo of "port"
    assert "unknown key 'prot'" in message
    assert "port" in message  # the list of the known keys shows what was meant


def test_a_misspelled_required_key_names_the_typo_first(tmp_path: Path) -> None:
    # "lisen" instead of "listen": two problems, but only the typo explains the other.
    message = error_of(write(tmp_path, listen=None, lisen='"0.0.0.0"'))
    assert "unknown key 'lisen'" in message


# ---- impossible values, one by one ----------------------------------------------------------

# key, the line as it stands in the file, a part of the message that says what is wrong
BAD_VALUES = [
    ("listen", '"::1"', "IPv4"),  # D29: IPv6 is out of scope
    ("listen", '"localhost"', "IPv4"),
    ("listen", "5", "string"),
    ("listen", '""', "string"),
    ("port", "0", "1 to 65535"),
    ("port", "65536", "1 to 65535"),
    ("port", '"8443"', "1 to 65535"),
    ("port", "true", "1 to 65535"),  # a bool is an int in Python
    ("port", "8443.5", "1 to 65535"),
    ("tun", '""', "string"),
    ("tun", '"a/b"', "1 to 15"),
    ("tun", '"abcdefghijklmnop"', "1 to 15"),  # 16 characters
    ("tun", '"my tun"', "1 to 15"),
    ("tun", "5", "string"),
    ("mtu", "100", "576 to 1500"),
    ("mtu", "9000", "576 to 1500"),
    ("mtu", '"1400"', "576 to 1500"),
    ("mtu", "false", "576 to 1500"),
    ("lan", '"10.10.20.0/24"', "list"),  # a string, not a list
    ("lan", '["10.10.20.1/24"]', "host bits"),
    ("lan", '["10.10.20"]', "not an IPv4 network"),
    ("lan", '["fe80::/64"]', "not an IPv4 network"),
    ("lan", "[5]", "string"),
    ("lan", '["10.10.10.0/25"]', "overlaps"),  # inside the tunnel network
    ("lan", '["10.0.0.0/8"]', "overlaps"),  # around the tunnel network
    ("ca", "5", "string"),
    ("cert", '""', "string"),
    ("key", "[]", "string"),
    ("crl", "true", "string"),
]


@pytest.mark.parametrize(("key", "line", "problem"), BAD_VALUES)
def test_an_impossible_value_names_its_key_and_the_problem(
    tmp_path: Path, key: str, line: str, problem: str
) -> None:
    message = error_of(write(tmp_path, **{key: line}))
    assert f": {key}: " in message
    assert problem in message
    assert str(tmp_path / "server.toml") in message


# The tunnel addresses are judged together, by the checks of Welcome. The message names all
# three keys and says what is wrong.
BAD_TUNNEL = [
    ("server_address", '"10.10.10.1"', "prefix length 32"),  # no prefix given
    ("server_address", '"10.10.10.1/8"', "prefix length 8"),  # D31: would hijack half the traffic
    ("server_address", '"10.10.10.1/31"', "prefix length 31"),
    ("server_address", '"fe80::1/64"', "not an IPv4 address"),
    ("server_address", '"10.10.10.1/33"', "netmask"),
    ("server_address", "5", "string"),
    ("client_address", '"10.10.10.1"', "same address"),
    ("client_address", '"10.10.11.2"', "not in the subnet"),
    ("client_address", '"10.10.10.0"', "network or broadcast"),
    ("client_address", '"10.10.10.255"', "network or broadcast"),
    ("client_address", '"10.10.10"', "not an IPv4 address"),
]


@pytest.mark.parametrize(("key", "line", "problem"), BAD_TUNNEL)
def test_impossible_tunnel_addresses_are_refused_with_the_reason(
    tmp_path: Path, key: str, line: str, problem: str
) -> None:
    message = error_of(write(tmp_path, **{key: line}))
    assert key in message
    assert problem in message


# ---- the file itself ------------------------------------------------------------------------


def test_a_missing_file_is_named(tmp_path: Path) -> None:
    message = error_of(tmp_path / "nothing.toml")
    assert str(tmp_path / "nothing.toml") in message
    assert "No such file" in message


def test_a_directory_instead_of_a_file_is_an_error(tmp_path: Path) -> None:
    assert "Is a directory" in error_of(tmp_path)


def test_a_syntax_error_names_the_line(tmp_path: Path) -> None:
    path = write(tmp_path)
    path.write_text(path.read_text() + "port = = 5\n")
    message = error_of(path)
    assert str(path) in message
    assert "line 12" in message  # tomllib says where


def test_a_file_that_is_not_utf8_is_an_error_and_not_a_traceback(tmp_path: Path) -> None:
    path = tmp_path / "server.toml"
    path.write_bytes(b'listen = "\xff\xfe"\n')
    assert str(path) in error_of(path)


def test_a_duplicate_key_is_an_error(tmp_path: Path) -> None:
    path = write(tmp_path)
    path.write_text(path.read_text() + "port = 1\n")
    assert str(path) in error_of(path)


# ======================================== the client =========================================

CLIENT_VALID = {
    "server": '"203.0.113.2"',
    "port": "9443",
    "server_name": '"vpn.bus.lab"',
    "tunnel": '"10.10.10.0/24"',
    "lan": '["10.10.20.0/24", "192.168.5.0/28"]',
    "tun": '"vpn1"',
    "ca": '"ca.crt"',
    "cert": '"clients/client1.chain.crt"',
    "key": '"/etc/busvpn/client1.key"',
}
CLIENT_OPTIONAL = {"port": 8443, "tun": "tun0"}
CLIENT_REQUIRED = [k for k in CLIENT_VALID if k not in CLIENT_OPTIONAL and k not in ("cert", "key")]


def write_client(directory: Path, **changes: str | None) -> Path:
    """Write the valid client file with some lines replaced; None leaves a key out."""
    lines = {**CLIENT_VALID, **changes}
    text = "".join(f"{key} = {value}\n" for key, value in lines.items() if value is not None)
    path = directory / "client.toml"
    path.write_text(text)
    return path


def client_error_of(path: Path, **options: Path) -> str:
    with pytest.raises(ConfigError) as info:
        load_client_config(path, **options)
    return str(info.value)


def test_a_valid_client_file_gives_every_value(tmp_path: Path) -> None:
    config = load_client_config(write_client(tmp_path))
    assert config.server == IPv4Address("203.0.113.2")
    assert config.port == 9443
    assert config.server_name == "vpn.bus.lab"
    assert config.tunnel == IPv4Network("10.10.10.0/24")
    assert config.lan == (IPv4Network("10.10.20.0/24"), IPv4Network("192.168.5.0/28"))
    assert config.tun == "vpn1"


def test_the_optional_client_keys_have_the_documented_defaults(tmp_path: Path) -> None:
    config = load_client_config(write_client(tmp_path, **dict.fromkeys(CLIENT_OPTIONAL)))
    assert (config.port, config.tun) == (8443, "tun0")


def test_relative_names_in_the_client_file_are_relative_to_the_file(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    (tmp_path / "etc").mkdir()
    (tmp_path / "elsewhere").mkdir()
    monkeypatch.chdir(tmp_path / "elsewhere")
    config = load_client_config(write_client(tmp_path / "etc"))
    assert config.ca == tmp_path / "etc" / "ca.crt"
    assert config.cert == tmp_path / "etc" / "clients" / "client1.chain.crt"
    assert config.key == Path("/etc/busvpn/client1.key")  # an absolute name stays


def test_certificate_and_key_of_the_command_line_replace_those_of_the_file_as_they_are(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.chdir(tmp_path)
    config = load_client_config(
        write_client(tmp_path), cert=Path("mine/c.crt"), key=Path("mine/c.key")
    )
    assert config.cert == Path("mine/c.crt")  # relative to the working directory, not the file
    assert config.key == Path("mine/c.key")


def test_the_command_line_can_replace_only_one_of_the_two(tmp_path: Path) -> None:
    config = load_client_config(write_client(tmp_path), key=Path("/run/other.key"))
    assert config.cert == tmp_path / "clients" / "client1.chain.crt"
    assert config.key == Path("/run/other.key")


def test_the_file_does_not_need_a_certificate_when_the_command_line_has_one(
    tmp_path: Path,
) -> None:
    path = write_client(tmp_path, cert=None, key=None)
    config = load_client_config(path, cert=Path("c.crt"), key=Path("c.key"))
    assert (config.cert, config.key) == (Path("c.crt"), Path("c.key"))


@pytest.mark.parametrize("key", ["cert", "key"])
def test_a_missing_certificate_or_key_says_that_the_command_line_can_give_it(
    tmp_path: Path, key: str
) -> None:
    message = client_error_of(write_client(tmp_path, **{key: None}))
    assert f"missing key '{key}'" in message and f"--{key}" in message


@pytest.mark.parametrize("key", CLIENT_REQUIRED)
def test_a_missing_required_client_key_is_named(tmp_path: Path, key: str) -> None:
    message = client_error_of(write_client(tmp_path, **{key: None}))
    assert f"missing key '{key}'" in message
    assert str(tmp_path / "client.toml") in message


def test_a_misspelled_client_key_is_an_error_and_not_ignored(tmp_path: Path) -> None:
    message = client_error_of(write_client(tmp_path, servr='"203.0.113.2"'))
    assert "unknown key 'servr'" in message


def test_the_server_file_is_not_accepted_as_a_client_file(tmp_path: Path) -> None:
    # Same format, other keys: a mix-up must be an error and not a client that runs on defaults.
    assert "unknown key" in client_error_of(write(tmp_path))


CLIENT_BAD_VALUES = [
    ("server", '"::1"', "IPv4"),  # D29
    ("server", '"vpn.bus.lab"', "IPv4"),  # a name: the check of the name has its own key
    ("server", "5", "string"),
    ("port", "0", "1 to 65535"),
    ("port", '"8443"', "1 to 65535"),
    ("server_name", '""', "string"),
    ("server_name", '"203.0.113.2/24"', "DNS name"),
    ("server_name", '"-vpn.bus.lab"', "DNS name"),
    ("server_name", '"vpn bus"', "DNS name"),
    ("server_name", "5", "string"),
    ("tunnel", '"10.10.10.2/24"', "host bits"),
    ("tunnel", '"10.10.10"', "not an IPv4 network"),
    ("tunnel", '["10.10.10.0/24"]', "string"),
    ("tunnel", '"10.0.0.0/8"', "prefix length 8"),  # D31: would hijack a quarter of the addresses
    ("tunnel", '"0.0.0.0/0"', "prefix length 0"),  # the whole default route
    ("tunnel", '"10.10.10.0/31"', "prefix length 31"),
    ("lan", '"10.10.20.0/24"', "list"),
    ("lan", '["fe80::/64"]', "not an IPv4 network"),
    ("lan", '["10.10.10.0/25"]', "overlaps"),
    ("lan", '["10.0.0.0/8"]', "overlaps"),
    ("tun", '"a/b"', "1 to 15"),
    ("ca", "5", "string"),
    ("cert", '""', "string"),
    ("key", "[]", "string"),
]


@pytest.mark.parametrize(("key", "line", "problem"), CLIENT_BAD_VALUES)
def test_an_impossible_client_value_names_its_key_and_the_problem(
    tmp_path: Path, key: str, line: str, problem: str
) -> None:
    message = client_error_of(write_client(tmp_path, **{key: line}))
    assert f": {key}: " in message
    assert problem in message
    assert str(tmp_path / "client.toml") in message


# The tunnel or a network behind the server must not contain the server's own address: the
# packets of the connection itself would be routed into the tunnel (they are encrypted, so
# the connection could never be made again).
@pytest.mark.parametrize(
    ("key", "line", "address"),
    [
        ("tunnel", '"203.0.113.0/24"', "203.0.113.2"),
        ("tunnel", '"10.10.10.0/24"', "10.10.10.77"),
        ("tunnel", '"203.0.0.0/16"', "203.0.113.2"),
        ("lan", '["10.10.20.0/24", "203.0.113.0/25"]', "203.0.113.2"),
        ("lan", '["203.0.113.2/32"]', "203.0.113.2"),
        ("lan", '["0.0.0.0/0"]', "203.0.113.2"),  # everything: the default route
    ],
)
def test_a_network_that_contains_the_address_of_the_server_is_refused(
    tmp_path: Path, key: str, line: str, address: str
) -> None:
    path = write_client(tmp_path, **{key: line, "server": f'"{address}"'})
    message = client_error_of(path)
    assert f": {key}: " in message
    assert f"contains the server's address {address}" in message
    assert "routed into the tunnel" in message


def test_a_network_next_to_the_address_of_the_server_is_fine(tmp_path: Path) -> None:
    config = load_client_config(write_client(tmp_path, lan='["203.0.113.4/30"]'))
    assert config.lan == (IPv4Network("203.0.113.4/30"),)


def test_an_empty_lan_means_only_the_server_itself_for_the_client_too(tmp_path: Path) -> None:
    assert load_client_config(write_client(tmp_path, lan="[]")).lan == ()


def test_a_missing_client_file_is_named(tmp_path: Path) -> None:
    message = client_error_of(tmp_path / "nothing.toml")
    assert str(tmp_path / "nothing.toml") in message and "No such file" in message
