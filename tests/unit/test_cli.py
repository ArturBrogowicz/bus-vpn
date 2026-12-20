"""Unit tests of busvpn.cli: arguments, exit codes and the message on stderr."""

from __future__ import annotations

import logging
import signal
import ssl
from pathlib import Path

import pytest

from busvpn import cli
from busvpn.config import ClientConfig, ServerConfig
from busvpn.link import LinkClosed
from busvpn.tun import TunError


def write_config(directory: Path, **changes: str) -> Path:
    """A valid file for the server, with some right-hand sides replaced (TOML text)."""
    values = {
        "listen": '"127.0.0.1"',
        "server_address": '"10.10.10.1/24"',
        "client_address": '"10.10.10.2"',
        "lan": "[]",
        "ca": '"ca.crt"',
        "cert": '"server.crt"',
        "key": '"server.key"',
        "crl": '"crls.pem"',
    } | changes
    path = directory / "server.toml"
    path.write_text("".join(f"{key} = {value}\n" for key, value in values.items()))
    return path


@pytest.fixture
def served(monkeypatch: pytest.MonkeyPatch) -> list[ServerConfig]:
    """Replaces serve(): the configuration that main() hands to it ends up in the list."""
    configs: list[ServerConfig] = []

    def fake_serve(config: ServerConfig) -> int:
        configs.append(config)
        return 0

    monkeypatch.setattr(cli, "serve", fake_serve)
    return configs


def test_a_valid_configuration_is_loaded_and_handed_to_serve(
    tmp_path: Path, served: list[ServerConfig]
) -> None:
    assert cli.main(["server", "--config", str(write_config(tmp_path))]) == 0
    assert [config.port for config in served] == [8443]


def test_the_exit_code_of_serve_is_the_exit_code_of_the_program(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(cli, "serve", lambda config: 7)
    assert cli.main(["server", "--config", str(write_config(tmp_path))]) == 7


def test_a_configuration_error_gives_code_2_and_a_message_with_the_key_and_no_traceback(
    tmp_path: Path, served: list[ServerConfig], capsys: pytest.CaptureFixture[str]
) -> None:
    path = write_config(tmp_path, port="70000")
    assert cli.main(["server", "--config", str(path)]) == 2
    err = capsys.readouterr().err
    assert err.startswith("busvpn: error: ")
    assert f"{path}: port: " in err
    assert "Traceback" not in err
    assert served == []  # nothing was started


def test_a_missing_configuration_file_gives_code_2(
    tmp_path: Path, served: list[ServerConfig], capsys: pytest.CaptureFixture[str]
) -> None:
    assert cli.main(["server", "--config", str(tmp_path / "nothing.toml")]) == 2
    assert "nothing.toml" in capsys.readouterr().err


def test_a_missing_tls_file_stops_the_program_with_code_2_and_the_file_name(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    # The real serve(): the TLS files are checked before the TUN device is opened, so this
    # needs no root. None of the files exists.
    assert cli.main(["server", "--config", str(write_config(tmp_path))]) == 2
    err = capsys.readouterr().err
    assert str(tmp_path / "ca.crt") in err
    assert "Traceback" not in err


@pytest.mark.parametrize("error", [TunError("cannot create TUN device 'tun0'"), OSError("in use")])
def test_a_failure_to_open_the_device_or_the_port_gives_code_1_and_its_message(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    error: Exception,
) -> None:
    def failing(config: ServerConfig) -> int:
        raise error

    monkeypatch.setattr(cli, "serve", failing)
    assert cli.main(["server", "--config", str(write_config(tmp_path))]) == 1
    assert capsys.readouterr().err == f"busvpn: error: {error}\n"


@pytest.mark.parametrize("argv", [[], ["server"], ["client"], ["server", "--config"]])
def test_wrong_arguments_are_a_usage_error(
    argv: list[str], capsys: pytest.CaptureFixture[str]
) -> None:
    with pytest.raises(SystemExit) as info:
        cli.main(argv)
    assert info.value.code == 2
    assert "usage:" in capsys.readouterr().err


@pytest.mark.parametrize(("flag", "level"), [([], logging.INFO), (["-v"], logging.DEBUG)])
def test_verbose_switches_on_the_debug_level(
    tmp_path: Path,
    served: list[ServerConfig],
    monkeypatch: pytest.MonkeyPatch,
    flag: list[str],
    level: int,
) -> None:
    settings: dict[str, object] = {}
    monkeypatch.setattr(logging, "basicConfig", lambda **kwargs: settings.update(kwargs))
    cli.main([*flag, "server", "--config", str(write_config(tmp_path))])
    assert settings["level"] == level


# ======================================== the client =========================================


def write_client_config(directory: Path, **changes: str | None) -> Path:
    """A valid file for the client, with some right-hand sides replaced (TOML text)."""
    values = {
        "server": '"203.0.113.2"',
        "server_name": '"vpn.bus.lab"',
        "tunnel": '"10.10.10.0/24"',
        "lan": '["10.10.20.0/24"]',
        "ca": '"ca.crt"',
        "cert": '"client.crt"',
        "key": '"client.key"',
    } | changes
    path = directory / "client.toml"
    path.write_text("".join(f"{key} = {value}\n" for key, value in values.items() if value))
    return path


@pytest.fixture
def ran(monkeypatch: pytest.MonkeyPatch) -> list[tuple[ClientConfig, ssl.SSLContext]]:
    """Replaces the TLS files and run_client(): what main() hands to it ends up in the list."""
    calls: list[tuple[ClientConfig, ssl.SSLContext]] = []
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    monkeypatch.setattr(cli, "client_context", lambda *args, **kwargs: context)
    monkeypatch.setattr(cli, "run_client", lambda config, ctx: calls.append((config, ctx)))
    return calls


def test_a_valid_client_configuration_is_loaded_and_handed_to_the_client(
    tmp_path: Path, ran: list[tuple[ClientConfig, ssl.SSLContext]]
) -> None:
    assert cli.main(["client", "--config", str(write_client_config(tmp_path))]) == 0
    assert [(config.port, config.cert) for config, _ in ran] == [(8443, tmp_path / "client.crt")]


def test_cert_and_key_of_the_command_line_win_over_the_file(
    tmp_path: Path, ran: list[tuple[ClientConfig, ssl.SSLContext]]
) -> None:
    argv = ["client", "--config", str(write_client_config(tmp_path)), "--cert", "a.crt"]
    assert cli.main([*argv, "--key", "a.key"]) == 0
    assert (ran[0][0].cert, ran[0][0].key) == (Path("a.crt"), Path("a.key"))


def test_a_client_configuration_error_gives_code_2_and_a_message_with_the_key(
    tmp_path: Path,
    ran: list[tuple[ClientConfig, ssl.SSLContext]],
    capsys: pytest.CaptureFixture[str],
) -> None:
    path = write_client_config(tmp_path, tunnel='"203.0.113.0/24"')
    assert cli.main(["client", "--config", str(path)]) == 2
    err = capsys.readouterr().err
    assert err.startswith("busvpn: error: ") and f"{path}: tunnel: " in err
    assert "Traceback" not in err
    assert ran == []  # nothing was started


def test_a_missing_certificate_is_a_configuration_error_that_names_the_option(
    tmp_path: Path,
    ran: list[tuple[ClientConfig, ssl.SSLContext]],
    capsys: pytest.CaptureFixture[str],
) -> None:
    path = write_client_config(tmp_path, cert="", key="")
    assert cli.main(["client", "--config", str(path)]) == 2
    assert "missing key 'cert' (or give --cert" in capsys.readouterr().err
    assert ran == []


def test_a_missing_tls_file_stops_the_client_with_code_2_and_the_file_name(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    # The real client_context(): none of the files exists, and nothing may be started.
    assert cli.main(["client", "--config", str(write_client_config(tmp_path))]) == 2
    err = capsys.readouterr().err
    assert str(tmp_path / "ca.crt") in err and "Traceback" not in err


@pytest.mark.parametrize(
    ("end", "code"),
    [
        (LinkClosed("cannot reach the server", final=False), 3),
        (LinkClosed("the server is busy", final=True), 4),
        # A refusal is a text, not a decision (D32): only the real server's answer is final.
        (LinkClosed("a certificate was refused", refusal="refused"), 3),
        (LinkClosed("our certificate was refused", refusal="refused", final=True), 4),
    ],
)
def test_the_end_of_the_connection_is_one_sentence_and_the_code_says_whether_to_retry(
    tmp_path: Path,
    ran: list[tuple[ClientConfig, ssl.SSLContext]],
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    end: LinkClosed,
    code: int,
) -> None:
    def ended(config: ClientConfig, ctx: ssl.SSLContext) -> None:
        raise end

    monkeypatch.setattr(cli, "run_client", ended)
    assert cli.main(["client", "--config", str(write_client_config(tmp_path))]) == code
    assert capsys.readouterr().err == f"busvpn: error: {end}\n"


def test_the_exit_codes_do_not_collide() -> None:
    codes = [0, 1, 2, cli.EXIT_CAN_RETRY, cli.EXIT_FINAL]
    assert len(set(codes)) == len(codes) and (cli.EXIT_CAN_RETRY, cli.EXIT_FINAL) == (3, 4)


@pytest.mark.parametrize("error", [TunError("cannot create TUN device 'tun0'"), OSError("broken")])
def test_a_failure_of_the_device_gives_code_1_for_the_client_too(
    tmp_path: Path,
    ran: list[tuple[ClientConfig, ssl.SSLContext]],
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    error: Exception,
) -> None:
    def failing(config: ClientConfig, ctx: ssl.SSLContext) -> None:
        raise error

    monkeypatch.setattr(cli, "run_client", failing)
    assert cli.main(["client", "--config", str(write_client_config(tmp_path))]) == 1
    assert capsys.readouterr().err == f"busvpn: error: {error}\n"


def test_both_signals_end_the_start_and_not_only_the_loop(
    tmp_path: Path, ran: list[tuple[ClientConfig, ssl.SSLContext]]
) -> None:
    # Set before run_client() is called, so that the passphrase question is covered too. It was
    # SIGTERM only, because SIGINT had Python's default; a job that a shell starts in the
    # background has SIGINT ignored and has to get the handler as well.
    saved = {n: signal.getsignal(n) for n in (signal.SIGINT, signal.SIGTERM)}
    signal.signal(signal.SIGINT, signal.SIG_IGN)
    try:
        cli.main(["client", "--config", str(write_client_config(tmp_path))])
        for number in saved:
            handler = signal.getsignal(number)
            assert callable(handler) and handler not in (signal.SIG_IGN, signal.SIG_DFL)
    finally:
        for number, handler in saved.items():
            signal.signal(number, handler)
