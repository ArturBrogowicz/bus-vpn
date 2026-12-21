"""Unit tests of busvpn.client, driven through `busvpn client` (cli.main): real TCP and real
TLS 1.3 on 127.0.0.1, a fake TUN device. No root is needed.

The other side is one of two things. The real Server class (in a thread, with a fake TUN device
of its own) answers for everything the real server does: login, BUSY, REPLACED, a refused
certificate, SHUTDOWN. A scripted server answers for what the real one never does: WELCOME with
another network, DATA before WELCOME, a silent connection, garbage, TLS 1.2 only. The test is
the one thread that runs the client, because only the main thread receives signals. What has to
happen while the client runs (a packet injected, a second client connecting) is done by a driver
thread, which then sends the signal that ends the run, or does not if the run ends by itself.

Sections: 1 login and the order of things, 2 packets, 3 how a connection ends (first attempt),
4 signals in each phase, 5 passphrase and key log, 6 certificate and key from the command line,
7 routes, 8 keepalive and dead peer detection, 9 the connection breaks and the client connects
again (D32, D35), 10 signals during an interruption and in the set-up, 11 the routes are watched
while the client runs (D33), 12 arbitrary input from the server after the login.

`ip` is a fake (fake_ip.FakeIp) that keeps a routing table, and the fake TUN device tells it what
the kernel does: a route for the address of the device when it opens, and the removal of every
route of the device when it closes.
"""

from __future__ import annotations

import contextlib
import errno
import logging
import os
import re
import select
import selectors
import signal
import socket
import ssl
import struct
import subprocess
import threading
import time
from collections import deque
from collections.abc import Callable, Iterator
from dataclasses import dataclass, field, replace
from ipaddress import IPv4Address, IPv4Interface, IPv4Network
from pathlib import Path
from types import SimpleNamespace
from typing import TYPE_CHECKING, Any

import hostile_stream
import pytest
from fake_ip import DEFAULT_TABLE, FakeIp, Route, Rule, done
from freeze import Freezer
from hypothesis import HealthCheck, given, settings

from busvpn import cli, routes
from busvpn import client as client_module
from busvpn import link as link_module
from busvpn import session as session_module
from busvpn.config import ServerConfig
from busvpn.framing import CloseReason, Frame, FrameDecoder, FrameType, Welcome, encode
from busvpn.server import Server
from busvpn.tls import client_context
from busvpn.tun import TunDevice

if TYPE_CHECKING:
    from conftest import Pki

SERVER_NAME = "vpn.bus.lab"
CLIENT_IP, SERVER_IP, LAN_IP = "10.10.10.2", "10.10.10.1", "10.10.20.2"
MTU = 1400
TIMEOUT = 5  # seconds; every wait in this file ends with a failure after this long
SHORT = 0.5  # the time limits of the client, where a test wants to see one expire
# What the user reads when the tunnel is gone, from RouteWatch.poll() and from every other end
# after the client has been connected (D35, F1). One sentence, as the routes module says it.
STOPPED = "The VPN has stopped: traffic for 10.10.10.0/24, 10.10.20.0/24 is not protected now"


# ---- helpers: packets, frames, a fake TUN device, waiting ------------------------------------


def ipv4_packet(source: str, destination: str, ident: int = 0, size: int = 40) -> bytes:
    """A valid IPv4 packet of `size` bytes (at least 20). `ident` tells packets apart."""
    header = struct.pack(
        "!BBHHHBBH4s4s",
        0x45,
        0,
        size,
        ident,
        0,
        64,
        17,
        0,
        IPv4Address(source).packed,
        IPv4Address(destination).packed,
    )
    return header + bytes(size - 20)


def with_ip_options(packet: bytes) -> bytes:
    """The same packet with four bytes of IP options (header length 6 words)."""
    options = bytes([0x46]) + packet[1:2] + struct.pack("!H", len(packet) + 4) + packet[4:20]
    return options + bytes(4) + packet[20:]


def data(packet: bytes) -> bytes:
    return encode(FrameType.DATA, packet)


def welcome_frame(address: str = f"{CLIENT_IP}/24", server: str = SERVER_IP) -> bytes:
    welcome = Welcome(IPv4Interface(address), IPv4Address(server), MTU)
    return encode(FrameType.WELCOME, welcome.pack())


def close_frame(reason: CloseReason) -> bytes:
    return encode(FrameType.CLOSE, bytes([reason]))


class FakeTun(TunDevice):
    """A TUN device with a file descriptor that select() accepts, and no kernel behind it.

    inject() puts a packet in the "kernel queue" and makes the descriptor readable; write()
    collects what would have reached the kernel.
    """

    def __init__(
        self,
        name: str = "",
        address: IPv4Interface | None = None,
        mtu: int = 0,
        ip: FakeIp | None = None,
    ) -> None:  # no super().__init__: there is no kernel device
        self.args = (name, address, mtu)  # what the client asked for
        self.name = name
        self._ip = ip
        if ip is not None and address is not None:
            ip.events.append(f"open {name}")
            ip.device_up(name, address)
        self._wake_r, self._wake_w = os.pipe()
        os.set_blocking(self._wake_r, False)
        self.queue: deque[bytes] = deque()
        self.written: list[bytes] = []
        self.closed = False

    def fileno(self) -> int:
        return self._wake_r

    def inject(self, packet: bytes) -> None:
        self.queue.append(packet)
        os.write(self._wake_w, b"x")

    def read(self) -> bytes | None:
        with contextlib.suppress(BlockingIOError):
            os.read(self._wake_r, 1)
        return self.queue.popleft() if self.queue else None

    def write(self, packet: bytes) -> bool:
        self.written.append(packet)
        return True

    def close(self) -> None:
        if not self.closed:
            self.closed = True
            os.close(self._wake_r)
            os.close(self._wake_w)
            if self._ip is not None:
                self._ip.events.append(f"close {self.name}")
                self._ip.device_down(self.name)


@dataclass
class Tuns:
    """Stands in for TunDevice in busvpn.client and remembers every device it made."""

    ip: FakeIp
    opened: list[FakeTun] = field(default_factory=list)
    # One entry for each time that the client said "The VPN has stopped ...": were all the devices
    # closed by then? A sentence that comes while the tunnel still carries traffic would be a lie.
    closed_when_gone: list[bool] = field(default_factory=list)

    def __call__(self, name: str, address: IPv4Interface, mtu: int) -> FakeTun:
        self.opened.append(FakeTun(name, address, mtu, self.ip))
        return self.opened[-1]

    @property
    def tun(self) -> FakeTun:
        wait_until(lambda: self.opened, "the client to open its TUN device")
        return self.opened[0]


def wait_until(condition: Callable[[], object], what: str, seconds: float = TIMEOUT) -> None:
    end = time.monotonic() + seconds
    while not condition():
        if time.monotonic() > end:
            pytest.fail(f"timeout while waiting for {what}")
        time.sleep(0.01)


def messages(caplog: pytest.LogCaptureFixture, start: str) -> list[str]:
    return [r.getMessage() for r in caplog.records if r.getMessage().startswith(start)]


def assert_the_tunnel_is_gone(caplog: pytest.LogCaptureFixture, tuns: Tuns, level: int) -> None:
    """The log has the sentence of D35 once, at `level`, and it came after the device was closed."""
    found = [r for r in caplog.records if r.getMessage().startswith("The VPN has stopped")]
    assert [r.getMessage() for r in found] == [STOPPED]
    assert found[0].levelno == level, found[0].levelname
    assert tuns.closed_when_gone == [True], "the sentence came while a device was still open"


def wait_for_log(caplog: pytest.LogCaptureFixture, text: str) -> str:
    wait_until(
        lambda: any(text in r.getMessage() for r in caplog.records), f"the log to say {text}"
    )
    return next(r.getMessage() for r in caplog.records if text in r.getMessage())


def free_port() -> int:
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return int(sock.getsockname()[1])


# ---- helpers: running the client --------------------------------------------------------------


@pytest.fixture(autouse=True)
def restore_signal_handlers() -> Iterator[None]:
    """main() and the client replace the handlers of the whole process."""
    numbers = (signal.SIGINT, signal.SIGTERM, signal.SIGALRM)
    saved = {n: signal.getsignal(n) for n in numbers}
    yield
    signal.alarm(0)
    for number, handler in saved.items():
        signal.signal(number, handler)


class SaysConnected(logging.Handler):
    """Puts "connected" into the list of events when the client says it, so that a test sees
    whether that was before or after the routes."""

    def __init__(self, events: list[str]) -> None:
        super().__init__()
        self.events = events

    def emit(self, record: logging.LogRecord) -> None:
        if record.getMessage().startswith("connected to"):
            self.events.append("connected")


@pytest.fixture(autouse=True)
def ip(monkeypatch: pytest.MonkeyPatch) -> Iterator[FakeIp]:
    """No test of this file runs the real `ip`: it needs root to add a route."""
    fake = FakeIp().install(monkeypatch)
    handler = SaysConnected(fake.events)
    logging.getLogger("busvpn.client").addHandler(handler)
    yield fake
    logging.getLogger("busvpn.client").removeHandler(handler)


class SaysGone(logging.Handler):
    """Looks at the devices at the moment when the client says that the tunnel is gone."""

    def __init__(self, tuns: Tuns) -> None:
        super().__init__()
        self.tuns = tuns

    def emit(self, record: logging.LogRecord) -> None:
        if record.getMessage().startswith("The VPN has stopped"):
            self.tuns.closed_when_gone.append(all(tun.closed for tun in self.tuns.opened))


@pytest.fixture(autouse=True)
def tuns(
    monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture, ip: FakeIp
) -> Iterator[Tuns]:
    caplog.set_level(logging.DEBUG, logger="busvpn")
    fake = Tuns(ip)
    monkeypatch.setattr(client_module, "TunDevice", fake)
    handler = SaysGone(fake)
    logging.getLogger("busvpn.client").addHandler(handler)
    yield fake
    logging.getLogger("busvpn.client").removeHandler(handler)


@pytest.fixture
def short_limits(monkeypatch: pytest.MonkeyPatch) -> None:
    for name in ("CONNECT_TIMEOUT", "HANDSHAKE_TIMEOUT", "WELCOME_TIMEOUT"):
        monkeypatch.setattr(client_module, name, SHORT)


@pytest.fixture
def config_file(tmp_path: Path, pki_copy: Pki) -> Callable[..., Path]:
    """config_file(port, **changes) -> a client configuration for client1; TOML text as values."""
    certificate, key = pki_copy.client("client1")

    def write(port: int, **changes: str | None) -> Path:
        values: dict[str, str | None] = {
            "server": '"127.0.0.1"',
            "port": str(port),
            "server_name": f'"{SERVER_NAME}"',
            "tunnel": '"10.10.10.0/24"',
            "lan": '["10.10.20.0/24"]',
            "tun": '"tun-test"',
            "ca": f'"{pki_copy.ca}"',
            "cert": f'"{certificate}"',
            "key": f'"{key}"',
        } | changes
        path = tmp_path / "client.toml"
        path.write_text("".join(f"{k} = {v}\n" for k, v in values.items() if v is not None))
        return path

    return write


def run_cli(
    argv: list[str],
    during: Callable[[], None] | None = None,
    then: signal.Signals | None = None,
) -> int:
    """cli.main(argv) in this thread, which is the only one that can receive signals.

    `during` runs in another thread from the start. When it has returned, the process gets the
    signal `then`, if there is one: the way to stop a client that does not end by itself. A
    failure in `during` is raised here, after the client has ended.
    """
    main = threading.get_ident()
    failures: list[BaseException] = []
    over = threading.Event()  # the client has ended

    def driver() -> None:
        try:
            assert during is not None
            during()
        except BaseException as exc:  # shown by the test
            failures.append(exc)
        finally:
            if then is not None and not over.is_set():
                signal.pthread_kill(main, then)

    def too_slow(number: int, frame: object) -> None:
        raise AssertionError("the client did not end")

    # If the client does not react, SIGALRM makes the test fail instead of hang.
    signal.signal(signal.SIGALRM, too_slow)
    signal.alarm(20)
    thread = threading.Thread(target=driver, daemon=True)
    if during is not None:
        thread.start()
    try:
        code = cli.main(argv)
    finally:
        over.set()
        signal.alarm(0)
    if during is not None:
        thread.join(TIMEOUT)
    if failures:
        raise failures[0]
    return code


def client_argv(path: Path, *options: str) -> list[str]:
    return ["client", "--config", str(path), *options]


# ---- helpers: the real server ----------------------------------------------------------------


@dataclass
class Running:
    server: Server
    tun: FakeTun
    thread: threading.Thread

    @property
    def port(self) -> int:
        return self.server.port

    def stop(self) -> None:
        self.server.stop()
        self.thread.join(TIMEOUT)
        assert not self.thread.is_alive(), "run() did not return after stop()"


@pytest.fixture
def real_server(pki_copy: Pki) -> Iterator[Callable[..., Running]]:
    """real_server(port=0) -> the real Server on a free port of 127.0.0.1, or on the given one (a
    server that is started again after it was stopped), with a fake TUN device."""
    started: list[Running] = []
    certificate, key = pki_copy.server
    config = ServerConfig(
        listen=IPv4Address("127.0.0.1"),
        port=0,
        tun="tun-server",
        welcome=Welcome(IPv4Interface(f"{CLIENT_IP}/24"), IPv4Address(SERVER_IP), MTU),
        lan=(IPv4Network("10.10.20.0/24"),),
        ca=pki_copy.ca,
        cert=certificate,
        key=key,
        crl=pki_copy.crl,
    )

    def make(port: int = 0) -> Running:
        tun = FakeTun()
        server = Server(replace(config, port=port), tun)
        thread = threading.Thread(target=server.run, daemon=True)
        thread.start()
        started.append(Running(server, tun, thread))
        return started[-1]

    yield make
    for running in started:
        running.stop()
        running.tun.close()


@pytest.fixture
def held_sessions(pki_copy: Pki) -> Iterator[Callable[[int, str], ssl.SSLSocket]]:
    """held_sessions(port, name) -> a logged-in client of the real server that stays connected."""
    sockets: list[ssl.SSLSocket] = []

    def login(port: int, name: str) -> ssl.SSLSocket:
        ctx = client_context(pki_copy.ca, *pki_copy.client(name))
        plain = socket.create_connection(("127.0.0.1", port), timeout=TIMEOUT)
        tls = ctx.wrap_socket(plain, server_hostname=SERVER_NAME)
        sockets.append(tls)
        decoder, frames = FrameDecoder(), []
        while not frames:
            frames = decoder.feed(tls.recv(4096))
        assert frames[0][0] is FrameType.WELCOME
        return tls

    yield login
    for tls in sockets:
        tls.close()


# ---- helpers: a server that is not ours ------------------------------------------------------

Behaviour = Callable[["Scripted", socket.socket], None]


class Scripted:
    """A server that does what the test says with the connections that it accepts: the first
    behaviour with the first connection, the second with the second, and so on. When the last
    one has been accepted the port is closed, so that a client that comes again is refused, as
    by a server that has gone away.

    `connections` has, for each connection, the frames that the client sent after the TLS
    handshake, in order; `received` has all of them.
    """

    def __init__(self, pki: Pki, *behaviours: Behaviour) -> None:
        self.pki = pki
        self.received: list[Frame] = []
        self.connections: list[list[Frame]] = []
        self._behaviours = behaviours
        self._sockets: list[socket.socket] = []
        self._listener = socket.create_server(("127.0.0.1", 0))
        self.port = int(self._listener.getsockname()[1])
        threading.Thread(target=self._run, daemon=True).start()

    def _run(self) -> None:
        for number, behaviour in enumerate(self._behaviours, start=1):
            try:
                sock, _ = self._listener.accept()
            except OSError:  # closed by the test
                return
            self._sockets.append(sock)
            self.connections.append([])
            if number == len(self._behaviours):
                self._listener.close()
            try:
                behaviour(self, sock)
            except (OSError, ssl.SSLError):  # the client may leave at any time, and so may we
                pass

    def handshake(
        self, sock: socket.socket, context: ssl.SSLContext | None = None
    ) -> ssl.SSLSocket:
        """TLS 1.3 handshake with the real server certificate. The client's certificate is not
        asked for: this server only has to speak, not to judge."""
        if context is None:
            context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            context.minimum_version = ssl.TLSVersion.TLSv1_3
            context.num_tickets = 0  # nothing but our frames may arrive, so that a test can tell
            context.load_cert_chain(*self.pki.server)
        sock.settimeout(TIMEOUT)
        return context.wrap_socket(sock, server_side=True)

    def listen_until_the_end(self, sock: socket.socket) -> None:
        """Read what the client sends, until it closes the connection."""
        decoder = FrameDecoder()
        while chunk := sock.recv(4096):
            if isinstance(sock, ssl.SSLSocket):
                frames = decoder.feed(chunk)
                self.received += frames
                self.connections[-1] += frames

    def close(self) -> None:
        self._listener.close()
        for sock in self._sockets:
            sock.close()


@pytest.fixture
def scripted(pki_copy: Pki) -> Iterator[Callable[..., Scripted]]:
    started: list[Scripted] = []

    def start(*behaviours: Behaviour) -> Scripted:
        started.append(Scripted(pki_copy, *behaviours))
        return started[-1]

    yield start
    for script in started:
        script.close()


def says(*chunks: bytes, then: str = "wait") -> Behaviour:
    """Finish the TLS handshake and send the chunks, each in its own TLS record with a pause
    after it, so that the client has handled one before the next arrives. A test that wants
    frames in one record passes them as one chunk. Then wait for the client (`then="wait"`),
    close without a CLOSE frame ("close") or reset the connection ("reset")."""

    def behave(script: Scripted, sock: socket.socket) -> None:
        tls = script.handshake(sock)
        for chunk in chunks:
            tls.sendall(chunk)
            time.sleep(0.2)
        if then == "reset":
            tls.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack("ii", 1, 0))
        if then != "wait":
            tls.close()
            return
        script.listen_until_the_end(tls)

    return behave


def silent_tcp(script: Scripted, sock: socket.socket) -> None:
    """Accepts the connection and does nothing. A real server that hangs."""
    script.listen_until_the_end(sock)


def finishes_tls_and_says_nothing(script: Scripted, sock: socket.socket) -> None:
    script.listen_until_the_end(script.handshake(sock))


def only_tls_12(script: Scripted, sock: socket.socket) -> None:
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.maximum_version = ssl.TLSVersion.TLSv1_2
    context.load_cert_chain(*script.pki.server)
    script.handshake(sock, context)


def with_a_certificate_of(label: str) -> Behaviour:
    """Handshake with the certificate of an entry of the negative set, as the server's."""

    def behave(script: Scripted, sock: socket.socket) -> None:
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.load_cert_chain(*script.pki.bad(label))
        script.handshake(sock, context)

    return behave


def not_tls_at_all(script: Scripted, sock: socket.socket) -> None:
    sock.sendall(b"HTTP/1.0 400 Bad Request\r\n\r\n")
    script.listen_until_the_end(sock)


# ---- 1. login and the order of things --------------------------------------------------------


def test_a_valid_certificate_logs_in_and_the_device_gets_the_address_of_welcome(
    real_server: Callable[..., Running],
    config_file: Callable[..., Path],
    tuns: Tuns,
    caplog: pytest.LogCaptureFixture,
    capsys: pytest.CaptureFixture[str],
) -> None:
    server = real_server()

    def during() -> None:
        wait_for_log(caplog, "connected to")
        assert tuns.tun.args == ("tun-test", IPv4Interface(f"{CLIENT_IP}/24"), MTU)

    started = time.monotonic()
    assert run_cli(client_argv(config_file(server.port)), during, then=signal.SIGTERM) == 0
    assert time.monotonic() - started < 2  # "within about a second", and a loaded machine

    connected = messages(caplog, "connected to")
    assert len(connected) == 1
    assert re.fullmatch(
        rf"connected to 127\.0\.0\.1:{server.port} "
        rf"\(certificate for '{re.escape(SERVER_NAME)}' verified, TLSv1\.3 TLS_\w+\) "
        rf"as {CLIENT_IP}, tunnel 10\.10\.10\.0/24, server {SERVER_IP}, MTU {MTU}, "
        r"networks behind it: 10\.10\.20\.0/24",
        connected[0],
    ), connected[0]
    assert tuns.opened[0].closed  # the device is removed
    assert "Traceback" not in capsys.readouterr().err
    # The server was told: it did not see a lost connection.
    wait_for_log(caplog, "session of 'client1' ended: the client ended it: SHUTDOWN")


def test_the_connected_line_names_the_server_the_version_and_the_cipher_the_server_agrees(
    real_server: Callable[..., Running],
    config_file: Callable[..., Path],
    caplog: pytest.LogCaptureFixture,
) -> None:
    # The server logs what it negotiated; the client must say the same, not a guess of its own.
    server = real_server()

    def during() -> None:
        wait_for_log(caplog, "connected to")

    assert run_cli(client_argv(config_file(server.port)), during, then=signal.SIGTERM) == 0
    seen_by_server = messages(caplog, "session started")[0]
    found = re.search(r"address \S+, (TLSv\S+) (\S+)$", seen_by_server)
    assert found, seen_by_server
    version, cipher = found.groups()
    (line,) = messages(caplog, "connected to")
    assert f"certificate for '{SERVER_NAME}' verified" in line
    assert f", {version} {cipher})" in line, (line, seen_by_server)


def test_the_device_is_opened_only_after_welcome_and_connected_only_after_the_device(
    scripted: Callable[..., Scripted],
    config_file: Callable[..., Path],
    tuns: Tuns,
    caplog: pytest.LogCaptureFixture,
) -> None:
    release = threading.Event()

    def late_welcome(script: Scripted, sock: socket.socket) -> None:
        tls = script.handshake(sock)  # the TLS handshake is over, the login is not
        release.wait(TIMEOUT)
        tls.sendall(welcome_frame())
        script.listen_until_the_end(tls)

    server = scripted(late_welcome)
    seen: dict[str, object] = {}

    def during() -> None:
        time.sleep(0.5)  # a client that opens the device after the handshake does it now
        seen["opened before WELCOME"] = list(tuns.opened)
        seen["said before WELCOME"] = messages(caplog, "connected to")
        release.set()
        wait_until(lambda: tuns.opened, "the device after WELCOME")
        seen["said with the device"] = messages(caplog, "connected to")

    assert run_cli(client_argv(config_file(server.port)), during, then=signal.SIGTERM) == 0
    assert seen["opened before WELCOME"] == [] and seen["said before WELCOME"] == []
    # The line is written when the device exists, so a device that cannot be opened is not
    # reported as connected.
    assert len(seen["said with the device"]) == 1  # type: ignore[arg-type]


def test_a_device_that_cannot_be_opened_is_not_reported_as_connected(
    real_server: Callable[..., Running],
    config_file: Callable[..., Path],
    monkeypatch: pytest.MonkeyPatch,
    caplog: pytest.LogCaptureFixture,
    capsys: pytest.CaptureFixture[str],
) -> None:
    from busvpn.tun import TunError

    def refused(*args: object) -> None:
        raise TunError("cannot create TUN device 'tun-test': permission denied")

    monkeypatch.setattr(client_module, "TunDevice", refused)
    server = real_server()
    assert run_cli(client_argv(config_file(server.port))) == 1
    assert "permission denied" in capsys.readouterr().err
    assert messages(caplog, "connected to") == []
    assert messages(caplog, "The VPN has stopped") == []  # nothing was protected yet
    # It leaves the server a clear goodbye and not a lost connection.
    wait_for_log(caplog, "session of 'client1' ended: the client ended it: SHUTDOWN")


# ---- 2. packets ------------------------------------------------------------------------------


def test_packets_pass_both_ways_through_the_real_server(
    real_server: Callable[..., Running],
    config_file: Callable[..., Path],
    tuns: Tuns,
    caplog: pytest.LogCaptureFixture,
) -> None:
    server = real_server()
    to_server = ipv4_packet(CLIENT_IP, SERVER_IP, ident=1)
    to_lan = ipv4_packet(CLIENT_IP, LAN_IP, ident=2)
    from_server = ipv4_packet(SERVER_IP, CLIENT_IP, ident=3)
    from_lan = ipv4_packet(LAN_IP, CLIENT_IP, ident=4)

    def during() -> None:
        wait_for_log(caplog, "connected to")
        tuns.tun.inject(to_server)
        tuns.tun.inject(to_lan)
        wait_until(lambda: len(server.tun.written) == 2, "both packets at the server's device")
        server.tun.inject(from_server)
        server.tun.inject(from_lan)
        wait_until(lambda: len(tuns.tun.written) == 2, "both replies at the client's device")

    assert run_cli(client_argv(config_file(server.port)), during, then=signal.SIGTERM) == 0
    assert server.tun.written == [to_server, to_lan]
    assert tuns.tun.written == [from_server, from_lan]
    summary = messages(caplog, "session ended")[0]
    assert "to server: 2 packets, 80 bytes, dropped: none" in summary
    assert "from server: 2 packets, 80 bytes, dropped: none" in summary
    assert re.search(r"; lasted \d+ s$", summary), summary


def test_packets_that_break_the_rules_are_dropped_and_counted_in_both_directions(
    scripted: Callable[..., Scripted],
    config_file: Callable[..., Path],
    tuns: Tuns,
    caplog: pytest.LogCaptureFixture,
) -> None:
    good_in = [ipv4_packet(SERVER_IP, CLIENT_IP, ident=1), ipv4_packet(LAN_IP, CLIENT_IP, ident=2)]
    bad_in = [
        ipv4_packet("8.8.8.8", CLIENT_IP),  # a source that the server must not have
        ipv4_packet(SERVER_IP, "10.10.10.9"),  # for somebody else
        b"\x60" + bytes(39),  # IPv6 (D29)
        with_ip_options(ipv4_packet(SERVER_IP, CLIENT_IP)),  # D30
        ipv4_packet(SERVER_IP, CLIENT_IP, size=MTU + 50),  # larger than the MTU of WELCOME
    ]
    # The server sends all of it behind WELCOME, in the same TLS record: the frames that arrive
    # together with WELCOME must be handled too.
    frames = [data(p) for p in (good_in[0], *bad_in, good_in[1])]
    server = scripted(says(welcome_frame() + b"".join(frames)))
    good_out = [ipv4_packet(CLIENT_IP, SERVER_IP, ident=3), ipv4_packet(CLIENT_IP, LAN_IP, ident=4)]
    bad_out = [
        ipv4_packet("10.10.10.9", SERVER_IP),  # not our address: somebody else's identity
        ipv4_packet(CLIENT_IP, "8.8.8.8"),  # not the server and not behind it
        ipv4_packet(CLIENT_IP, "10.10.10.9"),  # another host of the tunnel network
        b"\x60" + bytes(39),
    ]

    def during() -> None:
        for packet in (good_out[0], *bad_out, good_out[1]):
            tuns.tun.inject(packet)
        wait_until(lambda: len(server.received) == 2, "both good packets at the server")

    assert run_cli(client_argv(config_file(server.port)), during, then=signal.SIGTERM) == 0
    assert tuns.tun.written == good_in  # nothing else reached the kernel
    wait_until(lambda: len(server.received) == 3, "the goodbye")
    assert server.received == [
        (FrameType.DATA, good_out[0]),
        (FrameType.DATA, good_out[1]),
        (FrameType.CLOSE, bytes([CloseReason.SHUTDOWN])),
    ]
    summary = messages(caplog, "session ended")[0]
    assert (
        "to server: 2 packets, 80 bytes, dropped: bad source: 1, bad destination: 2, not IPv4: 1"
        in summary
    )
    assert (
        "from server: 2 packets, 80 bytes, dropped: bad source: 1, bad destination: 1, "
        "not IPv4: 1, IP options: 1, too large: 1" in summary
    )


def test_the_tun_device_is_not_read_while_the_link_is_full_and_is_read_again_when_it_has_room(
    scripted: Callable[..., Scripted],
    config_file: Callable[..., Path],
    tuns: Tuns,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    room = [False]  # what Link.has_room() says; the real one is tested with link.py
    monkeypatch.setattr(client_module.Link, "has_room", lambda self: room[0])
    wake_up = threading.Event()

    def welcome_and_then_a_keepalive(script: Scripted, sock: socket.socket) -> None:
        tls = script.handshake(sock)
        tls.sendall(welcome_frame())
        wake_up.wait(TIMEOUT)
        tls.sendall(encode(FrameType.KEEPALIVE))  # something for the loop to wake up for
        script.listen_until_the_end(tls)

    server = scripted(welcome_and_then_a_keepalive)
    packet = ipv4_packet(CLIENT_IP, SERVER_IP, ident=1)

    def during() -> None:
        tun = tuns.tun
        cpu = time.process_time()
        tun.inject(packet)
        time.sleep(0.5)  # long enough for a client that reads it anyway
        assert list(tun.queue) == [packet]  # the kernel keeps it, and drops when it is full
        # A client that kept watching a readable device it must not read would spin: select()
        # returns at once, every time. Asleep, it uses almost no CPU time.
        assert time.process_time() - cpu < 0.25
        room[0] = True
        wake_up.set()
        wait_until(lambda: (FrameType.DATA, packet) in server.received, "the packet to be sent")

    assert run_cli(client_argv(config_file(server.port)), during, then=signal.SIGTERM) == 0


def test_a_welcome_that_is_read_in_small_pieces_is_not_missed(
    scripted: Callable[..., Scripted],
    config_file: Callable[..., Path],
    tuns: Tuns,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    # With one byte per read, OpenSSL still holds most of the TLS record after the read limit of
    # a call, and select() says nothing: the login has to read on by itself, at once. The
    # server sends nothing else, so nothing wakes a login that waits instead.
    monkeypatch.setattr(link_module, "READ_SIZE", 1)
    monkeypatch.setattr(client_module, "WELCOME_TIMEOUT", 3.0)
    server = scripted(says(welcome_frame()))

    def during() -> None:
        wait_until(lambda: tuns.opened, "the device after WELCOME", seconds=1.5)

    assert run_cli(client_argv(config_file(server.port)), during, then=signal.SIGTERM) == 0


def test_data_that_is_read_in_small_pieces_is_not_missed_in_the_loop(
    scripted: Callable[..., Scripted],
    config_file: Callable[..., Path],
    tuns: Tuns,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(link_module, "READ_SIZE", 1)
    packet = ipv4_packet(SERVER_IP, CLIENT_IP, ident=1)
    server = scripted(says(welcome_frame() + data(packet)))  # one record, 55 reads

    def during() -> None:
        wait_until(lambda: tuns.tun.written == [packet], "the packet at the device", seconds=3)

    assert run_cli(client_argv(config_file(server.port)), during, then=signal.SIGTERM) == 0


# ---- 3. how a connection ends ----------------------------------------------------------------
#
# Every row: what the other side does, the exit code (3: a new attempt may work, 4: it will not),
# a part of the sentence for the user, and whether the device was opened.

FINAL, RETRY = cli.EXIT_FINAL, cli.EXIT_CAN_RETRY


def test_the_exit_codes_are_documented_and_different() -> None:
    assert (RETRY, FINAL) == (3, 4)


@pytest.mark.parametrize(
    ("label", "sentence"),
    [
        ("expired", "it has expired"),
        ("revoked", "it has been revoked"),
        ("rogue-ca", "does not trust the CA that issued it"),
        ("wrong-eku", "it is not meant for this use"),
    ],
)
def test_a_client_certificate_that_the_server_refuses_is_final_and_names_the_reason(
    real_server: Callable[..., Running],
    config_file: Callable[..., Path],
    pki_copy: Pki,
    tuns: Tuns,
    caplog: pytest.LogCaptureFixture,
    capsys: pytest.CaptureFixture[str],
    label: str,
    sentence: str,
) -> None:
    server = real_server()
    certificate, key = pki_copy.bad(label)
    argv = client_argv(config_file(server.port), "--cert", str(certificate), "--key", str(key))
    assert run_cli(argv) == FINAL
    err = capsys.readouterr().err
    assert err.startswith("busvpn: error: The peer refused our certificate: ")
    assert sentence in err
    assert err.count("\n") == 1  # one sentence, no traceback
    assert tuns.opened == []  # the TLS handshake had finished, the server had not accepted
    assert messages(caplog, "connected to") == []


def test_a_wrong_server_name_is_refused_before_anything_is_changed_and_is_not_final(
    real_server: Callable[..., Running],
    config_file: Callable[..., Path],
    tuns: Tuns,
    capsys: pytest.CaptureFixture[str],
) -> None:
    server = real_server()
    path = config_file(server.port, server_name='"other.bus.lab"')
    # Not final (D32): whoever sits on the path can show another certificate. It was 4 before.
    assert run_cli(client_argv(path)) == RETRY
    err = capsys.readouterr().err
    assert "The peer's certificate was refused: it does not match the configured server name" in err
    assert tuns.opened == []


def test_a_server_certificate_of_a_foreign_ca_is_refused_and_is_not_final(
    scripted: Callable[..., Scripted],
    config_file: Callable[..., Path],
    tuns: Tuns,
    capsys: pytest.CaptureFixture[str],
) -> None:
    server = scripted(with_a_certificate_of("rogue-ca"))
    assert run_cli(client_argv(config_file(server.port))) == RETRY  # it was 4 before D32
    assert "not issued by our root CA" in capsys.readouterr().err
    assert tuns.opened == []


def test_busy_at_the_first_attempt_is_final_and_the_device_is_never_opened(
    real_server: Callable[..., Running],
    held_sessions: Callable[[int, str], ssl.SSLSocket],
    config_file: Callable[..., Path],
    tuns: Tuns,
    caplog: pytest.LogCaptureFixture,
    capsys: pytest.CaptureFixture[str],
) -> None:
    server = real_server()
    held_sessions(server.port, "client2")  # somebody else is connected
    assert run_cli(client_argv(config_file(server.port))) == FINAL  # D35 keeps this
    assert (
        capsys.readouterr().err
        == "busvpn: error: the server is busy, another client is connected\n"
    )
    assert tuns.opened == []
    assert messages(caplog, "next attempt in") == []  # not retried
    assert messages(caplog, "The VPN has stopped") == []  # no tunnel existed that could be gone


def test_replaced_is_final_and_the_device_is_removed(
    real_server: Callable[..., Running],
    held_sessions: Callable[[int, str], ssl.SSLSocket],
    config_file: Callable[..., Path],
    tuns: Tuns,
    caplog: pytest.LogCaptureFixture,
    capsys: pytest.CaptureFixture[str],
) -> None:
    server = real_server()

    def during() -> None:
        wait_for_log(caplog, "connected to")
        held_sessions(server.port, "client1")  # the same identity again, from elsewhere

    assert run_cli(client_argv(config_file(server.port)), during) == FINAL
    assert "replaced this connection by a newer one" in capsys.readouterr().err
    assert tuns.opened[0].closed
    assert_the_tunnel_is_gone(caplog, tuns, logging.ERROR)


def test_nobody_listening_is_worth_a_retry(
    config_file: Callable[..., Path],
    tuns: Tuns,
    capsys: pytest.CaptureFixture[str],
) -> None:
    port = free_port()
    assert run_cli(client_argv(config_file(port))) == RETRY
    assert (
        capsys.readouterr().err
        == f"busvpn: error: cannot reach the server 127.0.0.1:{port}: Connection refused\n"
    )
    assert tuns.opened == []


@pytest.mark.usefixtures("short_limits")
def test_a_connect_that_never_completes_is_worth_a_retry_after_the_time_limit(
    config_file: Callable[..., Path],
    tuns: Tuns,
    capsys: pytest.CaptureFixture[str],
) -> None:
    with full_backlog() as port:
        started = time.monotonic()
        assert run_cli(client_argv(config_file(port))) == RETRY
    assert SHORT <= time.monotonic() - started < SHORT + 2
    assert f"cannot reach the server 127.0.0.1:{port}: timed out" in capsys.readouterr().err
    assert tuns.opened == []


@contextlib.contextmanager
def full_backlog() -> Iterator[int]:
    """A listening port whose queue is full and that never accepts: the next SYN is dropped, so
    connect() waits, as for a host that does not answer."""
    with socket.socket() as listener:
        listener.bind(("127.0.0.1", 0))
        listener.listen(0)
        port = listener.getsockname()[1]
        fillers = []
        for _ in range(3):
            filler = socket.socket()
            filler.setblocking(False)
            filler.connect_ex(("127.0.0.1", port))
            fillers.append(filler)
        try:
            yield int(port)
        finally:
            for filler in fillers:
                filler.close()


@pytest.mark.usefixtures("short_limits")
def test_a_server_that_accepts_tcp_and_stays_silent_is_worth_a_retry(
    scripted: Callable[..., Scripted],
    config_file: Callable[..., Path],
    tuns: Tuns,
    capsys: pytest.CaptureFixture[str],
) -> None:
    server = scripted(silent_tcp)
    assert run_cli(client_argv(config_file(server.port))) == RETRY
    assert (
        capsys.readouterr().err == "busvpn: error: the TLS handshake did not finish within 0.5 s\n"
    )
    assert tuns.opened == []


@pytest.mark.usefixtures("short_limits")
def test_a_server_that_finishes_tls_and_never_sends_welcome_is_worth_a_retry(
    scripted: Callable[..., Scripted],
    config_file: Callable[..., Path],
    tuns: Tuns,
    capsys: pytest.CaptureFixture[str],
) -> None:
    server = scripted(finishes_tls_and_says_nothing)
    assert run_cli(client_argv(config_file(server.port))) == RETRY
    assert capsys.readouterr().err == "busvpn: error: the server sent no WELCOME within 0.5 s\n"
    assert tuns.opened == []
    wait_until(lambda: server.received, "the goodbye")
    assert server.received == [(FrameType.CLOSE, bytes([CloseReason.SHUTDOWN]))]


@pytest.mark.parametrize("then", ["close", "reset"])
def test_a_break_without_a_close_frame_before_welcome_is_worth_a_retry(
    scripted: Callable[..., Scripted],
    config_file: Callable[..., Path],
    tuns: Tuns,
    capsys: pytest.CaptureFixture[str],
    then: str,
) -> None:
    server = scripted(says(then=then))  # the first attempt: it ends with its reason
    assert run_cli(client_argv(config_file(server.port))) == RETRY
    err = capsys.readouterr().err
    assert "connection lost" in err
    assert ("reset by the peer" if then == "reset" else "no CLOSE frame") in err
    assert tuns.opened == []


def test_a_server_that_sends_data_before_welcome_is_a_protocol_violation(
    scripted: Callable[..., Scripted],
    config_file: Callable[..., Path],
    tuns: Tuns,
    capsys: pytest.CaptureFixture[str],
) -> None:
    server = scripted(says(data(ipv4_packet(SERVER_IP, CLIENT_IP)), welcome_frame()))
    assert run_cli(client_argv(config_file(server.port))) == FINAL
    assert "the server broke the protocol: DATA frame before WELCOME" in capsys.readouterr().err
    assert tuns.opened == []
    wait_until(lambda: server.received, "the goodbye")
    assert server.received == [(FrameType.CLOSE, bytes([CloseReason.PROTOCOL_ERROR]))]


def test_a_welcome_with_another_tunnel_network_is_refused_and_the_device_is_never_opened(
    scripted: Callable[..., Scripted],
    config_file: Callable[..., Path],
    tuns: Tuns,
    capsys: pytest.CaptureFixture[str],
) -> None:
    server = scripted(says(welcome_frame("10.10.30.2/24", "10.10.30.1")))
    assert run_cli(client_argv(config_file(server.port))) == FINAL
    assert (
        "the server offers the tunnel network 10.10.30.0/24, "
        "the configuration expects 10.10.10.0/24" in capsys.readouterr().err
    )
    assert tuns.opened == []
    wait_until(lambda: server.received, "the goodbye")
    assert server.received == [(FrameType.CLOSE, bytes([CloseReason.PROTOCOL_ERROR]))]


def test_a_welcome_with_the_same_addresses_and_a_longer_prefix_is_another_network(
    scripted: Callable[..., Scripted],
    config_file: Callable[..., Path],
    tuns: Tuns,
) -> None:
    # /25 inside the configured /24: the kernel would route a part of the network, not all of it.
    server = scripted(says(welcome_frame("10.10.10.2/25")))
    assert run_cli(client_argv(config_file(server.port))) == FINAL
    assert tuns.opened == []


def test_a_welcome_that_is_not_valid_is_a_protocol_violation(
    scripted: Callable[..., Scripted],
    config_file: Callable[..., Path],
    tuns: Tuns,
    capsys: pytest.CaptureFixture[str],
) -> None:
    bad = encode(
        FrameType.WELCOME,
        Welcome(IPv4Interface("10.10.10.2/24"), IPv4Address("10.10.10.1"), MTU)
        .pack()
        .replace(b"\x18", b"\x08", 1),
    )
    server = scripted(says(bad))  # prefix length 8, which would put a /8 route into the kernel
    assert run_cli(client_argv(config_file(server.port))) == FINAL
    assert "invalid WELCOME: prefix length 8" in capsys.readouterr().err
    assert tuns.opened == []


@pytest.mark.parametrize(
    ("what", "chunks", "sentence"),
    [
        ("garbage", [b"\x63\x00\x00"], "unknown frame type 99"),
        ("a second WELCOME", [welcome_frame()], "WELCOME frame after login"),
        ("a frame that is too short", [b"\x01\x00\x03abc"], "DATA frame with 3 payload bytes"),
    ],
)
def test_a_server_that_breaks_the_protocol_after_login_is_told_and_the_end_is_final(
    scripted: Callable[..., Scripted],
    config_file: Callable[..., Path],
    tuns: Tuns,
    caplog: pytest.LogCaptureFixture,
    capsys: pytest.CaptureFixture[str],
    what: str,
    chunks: list[bytes],
    sentence: str,
) -> None:
    server = scripted(says(welcome_frame(), *chunks))
    assert run_cli(client_argv(config_file(server.port))) == FINAL, what
    assert f"the server broke the protocol: {sentence}" in capsys.readouterr().err
    assert tuns.opened[0].closed
    wait_until(lambda: server.received, "the goodbye")
    assert server.received == [(FrameType.CLOSE, bytes([CloseReason.PROTOCOL_ERROR]))]
    assert_the_tunnel_is_gone(caplog, tuns, logging.ERROR)


# SHUTDOWN and BUSY after WELCOME are not in the table on purpose: the client does not end then, it
# connects again (section 9, D35).
@pytest.mark.parametrize(
    ("reason", "code", "sentence", "after_welcome"),
    [
        (CloseReason.SHUTDOWN, RETRY, "the server is shutting down", False),
        (CloseReason.BUSY, FINAL, "the server is busy", False),
        (CloseReason.REPLACED, FINAL, "replaced this connection", False),
        (CloseReason.REPLACED, FINAL, "replaced this connection", True),
        (CloseReason.PROTOCOL_ERROR, FINAL, "the server reports a protocol error", False),
        (CloseReason.PROTOCOL_ERROR, FINAL, "the server reports a protocol error", True),
    ],
)
def test_every_close_reason_of_the_server_has_its_own_sentence_and_class(
    scripted: Callable[..., Scripted],
    config_file: Callable[..., Path],
    tuns: Tuns,
    capsys: pytest.CaptureFixture[str],
    reason: CloseReason,
    code: int,
    sentence: str,
    after_welcome: bool,
) -> None:
    frames = [welcome_frame()] if after_welcome else []
    server = scripted(says(*frames, close_frame(reason)))
    assert run_cli(client_argv(config_file(server.port))) == code
    assert sentence in capsys.readouterr().err
    assert bool(tuns.opened) is after_welcome  # before WELCOME nothing was opened


def test_a_server_with_tls_12_only_is_not_final_and_the_sentence_says_what_is_needed(
    scripted: Callable[..., Scripted],
    config_file: Callable[..., Path],
    tuns: Tuns,
    capsys: pytest.CaptureFixture[str],
) -> None:
    server = scripted(only_tls_12)
    assert run_cli(client_argv(config_file(server.port))) == RETRY  # it was 4 before D32
    err = capsys.readouterr().err
    assert "TLSV1_ALERT_PROTOCOL_VERSION" in err and "needs a peer that speaks TLS 1.3" in err
    assert tuns.opened == []


def test_a_server_that_does_not_speak_tls_is_not_final(
    scripted: Callable[..., Scripted],
    config_file: Callable[..., Path],
    tuns: Tuns,
    capsys: pytest.CaptureFixture[str],
) -> None:
    server = scripted(not_tls_at_all)
    assert run_cli(client_argv(config_file(server.port))) == RETRY  # it was 4 before D32
    assert "needs a peer that speaks TLS 1.3" in capsys.readouterr().err
    assert tuns.opened == []


def test_the_value_that_a_reconnect_loop_reads_is_final_not_the_text(
    scripted: Callable[..., Scripted],
    config_file: Callable[..., Path],
    real_server: Callable[..., Running],
    pki_copy: Pki,
) -> None:
    from busvpn.config import load_client_config
    from busvpn.link import LinkClosed

    def ending(port: int) -> LinkClosed:
        config = load_client_config(config_file(port))
        ctx = client_context(config.ca, config.cert, config.key)
        with pytest.raises(LinkClosed) as info:
            client_module.run_client(config, ctx)
        return info.value

    assert ending(free_port()).final is False
    assert ending(scripted(only_tls_12).port).final is False  # it was True before D32
    assert ending(scripted(says(close_frame(CloseReason.SHUTDOWN))).port).final is False
    assert ending(scripted(says(close_frame(CloseReason.BUSY))).port).final is True


# ---- 4. signals in each phase ----------------------------------------------------------------
#
# A signal ends the client with code 0 within about a second, whatever it is waiting for. The
# time limits stay at 10 s here: it is the signal that has to end the wait.


@pytest.mark.parametrize("number", [signal.SIGINT, signal.SIGTERM])
def test_a_signal_ends_a_connect_that_is_waiting(
    config_file: Callable[..., Path],
    tuns: Tuns,
    caplog: pytest.LogCaptureFixture,
    capsys: pytest.CaptureFixture[str],
    number: signal.Signals,
) -> None:
    with full_backlog() as port:
        started = time.monotonic()
        assert run_cli(client_argv(config_file(port)), lambda: time.sleep(0.3), then=number) == 0
    assert time.monotonic() - started < 2
    assert "Traceback" not in capsys.readouterr().err
    assert tuns.opened == []
    assert messages(caplog, "stopped on request")
    assert messages(caplog, "The VPN has stopped") == []  # there was no tunnel to lose


@pytest.mark.parametrize("number", [signal.SIGINT, signal.SIGTERM])
def test_a_signal_ends_a_handshake_that_is_waiting(
    scripted: Callable[..., Scripted],
    config_file: Callable[..., Path],
    tuns: Tuns,
    capsys: pytest.CaptureFixture[str],
    number: signal.Signals,
) -> None:
    server = scripted(silent_tcp)
    started = time.monotonic()
    assert run_cli(client_argv(config_file(server.port)), lambda: time.sleep(0.3), then=number) == 0
    assert time.monotonic() - started < 2
    assert "Traceback" not in capsys.readouterr().err
    assert tuns.opened == []


@pytest.mark.parametrize("number", [signal.SIGINT, signal.SIGTERM])
def test_a_signal_while_waiting_for_welcome_says_goodbye_and_opens_nothing(
    scripted: Callable[..., Scripted],
    config_file: Callable[..., Path],
    tuns: Tuns,
    capsys: pytest.CaptureFixture[str],
    number: signal.Signals,
) -> None:
    server = scripted(finishes_tls_and_says_nothing)
    started = time.monotonic()
    assert run_cli(client_argv(config_file(server.port)), lambda: time.sleep(0.3), then=number) == 0
    assert time.monotonic() - started < 2
    assert "Traceback" not in capsys.readouterr().err
    assert tuns.opened == []
    wait_until(lambda: server.received, "the goodbye")
    assert server.received == [(FrameType.CLOSE, bytes([CloseReason.SHUTDOWN]))]


@pytest.mark.parametrize("number", [signal.SIGINT, signal.SIGTERM])
def test_a_signal_while_running_says_goodbye_and_removes_the_device(
    real_server: Callable[..., Running],
    config_file: Callable[..., Path],
    tuns: Tuns,
    caplog: pytest.LogCaptureFixture,
    capsys: pytest.CaptureFixture[str],
    number: signal.Signals,
) -> None:
    server = real_server()

    def during() -> None:
        wait_for_log(caplog, "connected to")

    started = time.monotonic()
    assert run_cli(client_argv(config_file(server.port)), during, then=number) == 0
    assert time.monotonic() - started < 2
    assert "Traceback" not in capsys.readouterr().err
    assert tuns.opened[0].closed
    wait_for_log(caplog, "session of 'client1' ended: the client ended it: SHUTDOWN")


def test_a_second_signal_during_the_shutdown_changes_nothing(
    real_server: Callable[..., Running],
    config_file: Callable[..., Path],
    tuns: Tuns,
    caplog: pytest.LogCaptureFixture,
    capsys: pytest.CaptureFixture[str],
) -> None:
    server = real_server()
    main = threading.get_ident()

    def during() -> None:
        wait_for_log(caplog, "connected to")
        signal.pthread_kill(main, signal.SIGTERM)
        signal.pthread_kill(main, signal.SIGINT)

    assert run_cli(client_argv(config_file(server.port)), during) == 0
    assert "Traceback" not in capsys.readouterr().err
    assert tuns.opened[0].closed


# ---- 5. passphrase and key log ---------------------------------------------------------------

PASSPHRASE = "client-key-passphrase"


@pytest.fixture
def encrypted_key(pki_copy: Pki, tmp_path: Path) -> Path:
    """The key of client1 encrypted with PASSPHRASE; its certificate is the one of the file."""
    import subprocess

    encrypted = tmp_path / "client1.enc.key"
    subprocess.run(
        [
            "openssl",
            "pkcs8",
            "-topk8",
            "-v2",
            "aes-256-cbc",
            "-in",
            str(pki_copy.client("client1")[1]),
        ]
        + ["-out", str(encrypted), "-passout", "env:PASSPHRASE"],
        check=True,
        capture_output=True,
        env={**os.environ, "PASSPHRASE": PASSPHRASE},
    )
    encrypted.chmod(0o600)
    return encrypted


class Terminal:
    """Stands in for the terminal: whether there is one, what the user types, how often asked."""

    def __init__(self, monkeypatch: pytest.MonkeyPatch) -> None:
        self.attached = True
        self.answers: list[str | BaseException] = []
        self.asked: list[str] = []
        monkeypatch.setattr(cli.sys.stdin, "isatty", lambda: self.attached)
        monkeypatch.setattr(cli.getpass, "getpass", self._getpass)

    def _getpass(self, prompt: str = "") -> str:
        self.asked.append(prompt)
        answer = self.answers.pop(0)
        if isinstance(answer, BaseException):
            raise answer
        return answer


@pytest.fixture
def terminal(monkeypatch: pytest.MonkeyPatch) -> Terminal:
    return Terminal(monkeypatch)


def test_an_encrypted_key_is_asked_for_once_and_the_login_works(
    real_server: Callable[..., Running],
    config_file: Callable[..., Path],
    encrypted_key: Path,
    terminal: Terminal,
    tuns: Tuns,
    caplog: pytest.LogCaptureFixture,
    capsys: pytest.CaptureFixture[str],
) -> None:
    server = real_server()
    terminal.answers = [PASSPHRASE]

    def during() -> None:
        wait_for_log(caplog, "connected to")

    argv = client_argv(config_file(server.port), "--key", str(encrypted_key))
    assert run_cli(argv, during, then=signal.SIGTERM) == 0
    assert terminal.asked == [f"Passphrase for {encrypted_key}: "]
    assert PASSPHRASE not in capsys.readouterr().err + caplog.text


def test_an_encrypted_key_without_a_terminal_ends_with_a_clear_message_and_asks_nothing(
    config_file: Callable[..., Path],
    encrypted_key: Path,
    terminal: Terminal,
    tuns: Tuns,
    capsys: pytest.CaptureFixture[str],
) -> None:
    terminal.attached = False
    argv = client_argv(config_file(free_port()), "--key", str(encrypted_key))
    assert run_cli(argv) == 2
    err = capsys.readouterr().err
    assert f"private key {encrypted_key} is encrypted and there is no terminal" in err
    assert terminal.asked == []
    assert tuns.opened == []


def test_a_wrong_passphrase_ends_with_a_message_and_is_not_asked_again(
    config_file: Callable[..., Path],
    encrypted_key: Path,
    terminal: Terminal,
    tuns: Tuns,
    capsys: pytest.CaptureFixture[str],
    caplog: pytest.LogCaptureFixture,
) -> None:
    terminal.answers = ["not-the-passphrase", "second-try"]
    argv = client_argv(config_file(free_port()), "--key", str(encrypted_key))
    assert run_cli(argv) == 2
    err = capsys.readouterr().err
    assert f"wrong passphrase for private key {encrypted_key}" in err
    assert len(terminal.asked) == 1
    assert "not-the-passphrase" not in err + caplog.text
    assert tuns.opened == []


def test_a_key_without_a_passphrase_is_never_asked_for_one(
    real_server: Callable[..., Running],
    config_file: Callable[..., Path],
    terminal: Terminal,
    caplog: pytest.LogCaptureFixture,
) -> None:
    server = real_server()

    def during() -> None:
        wait_for_log(caplog, "connected to")

    assert run_cli(client_argv(config_file(server.port)), during, then=signal.SIGTERM) == 0
    assert terminal.asked == []


@pytest.mark.parametrize(
    ("typed", "code", "sentence"),
    [(EOFError(), 2, "no passphrase was given"), (KeyboardInterrupt(), 0, "busvpn: stopped")],
)
def test_ctrl_d_and_ctrl_c_at_the_question_end_the_program_without_a_traceback(
    config_file: Callable[..., Path],
    encrypted_key: Path,
    terminal: Terminal,
    capsys: pytest.CaptureFixture[str],
    typed: BaseException,
    code: int,
    sentence: str,
) -> None:
    terminal.answers = [typed]
    argv = client_argv(config_file(free_port()), "--key", str(encrypted_key))
    assert run_cli(argv) == code
    err = capsys.readouterr().err
    assert sentence in err and "Traceback" not in err


@pytest.mark.parametrize("number", [signal.SIGINT, signal.SIGTERM])
def test_a_signal_at_the_question_ends_the_program_like_ctrl_c_also_with_sigint_ignored(
    config_file: Callable[..., Path],
    encrypted_key: Path,
    terminal: Terminal,
    capsys: pytest.CaptureFixture[str],
    monkeypatch: pytest.MonkeyPatch,
    number: signal.Signals,
) -> None:
    signal.signal(signal.SIGINT, signal.SIG_IGN)  # a background job of a shell: the program sets
    # its own handlers, also for the question

    def killed_while_asking(prompt: str = "") -> str:
        signal.raise_signal(number)
        return "never"

    monkeypatch.setattr(cli.getpass, "getpass", killed_while_asking)
    argv = client_argv(config_file(free_port()), "--key", str(encrypted_key))
    assert run_cli(argv) == 0
    assert "Traceback" not in capsys.readouterr().err


def test_the_key_log_option_reaches_the_context_and_warns(
    config_file: Callable[..., Path],
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    caplog: pytest.LogCaptureFixture,
) -> None:
    contexts: list[ssl.SSLContext] = []
    monkeypatch.setattr(cli, "run_client", lambda config, ctx: contexts.append(ctx))
    keylog = tmp_path / "keys.log"
    assert run_cli(client_argv(config_file(free_port()), "--keylog", str(keylog))) == 0
    assert contexts[0].keylog_filename == str(keylog)
    assert oct(keylog.stat().st_mode & 0o777) == "0o600"
    assert any("session keys are written" in m for m in messages(caplog, "TLS session keys"))


def test_without_the_key_log_option_no_keys_are_written(
    config_file: Callable[..., Path], monkeypatch: pytest.MonkeyPatch
) -> None:
    contexts: list[ssl.SSLContext] = []
    monkeypatch.setattr(cli, "run_client", lambda config, ctx: contexts.append(ctx))
    monkeypatch.setenv("SSLKEYLOGFILE", "/nonexistent/keys")  # must not matter either
    assert run_cli(client_argv(config_file(free_port()))) == 0
    assert contexts[0].keylog_filename is None


def test_the_help_says_that_the_key_log_is_for_the_lab_and_lists_the_exit_codes(
    capsys: pytest.CaptureFixture[str],
) -> None:
    with pytest.raises(SystemExit):
        cli.main(["client", "--help"])
    out = capsys.readouterr().out
    assert "For lab use only" in " ".join(out.split())
    assert "\n  3  the first attempt to connect failed, and the server did not say no" in out
    assert "\n  4  the server itself said no, after the TLS handshake" in out
    assert "connects again by itself" in " ".join(out.split())  # what happens after the first one


# ---- 6. certificate and key from the command line --------------------------------------------


def test_the_certificate_and_key_of_the_command_line_decide_who_the_client_is(
    real_server: Callable[..., Running],
    config_file: Callable[..., Path],
    pki_copy: Pki,
    caplog: pytest.LogCaptureFixture,
) -> None:
    server = real_server()
    certificate, key = pki_copy.client("client2")

    def during() -> None:
        wait_for_log(caplog, "connected to")

    argv = client_argv(config_file(server.port), "--cert", str(certificate), "--key", str(key))
    assert run_cli(argv, during, then=signal.SIGTERM) == 0
    wait_for_log(caplog, "session started: 'client2'")
    assert not messages(caplog, "session started: 'client1'")


def test_a_relative_name_on_the_command_line_is_relative_to_the_working_directory(
    real_server: Callable[..., Running],
    config_file: Callable[..., Path],
    pki_copy: Pki,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    caplog: pytest.LogCaptureFixture,
) -> None:
    server = real_server()
    certificate, key = pki_copy.client("client2")
    # The configuration file is in tmp_path; the files are looked for where the shell stands.
    monkeypatch.chdir(certificate.parent)

    def during() -> None:
        wait_for_log(caplog, "connected to")

    argv = client_argv(config_file(server.port), "--cert", certificate.name, "--key", key.name)
    assert run_cli(argv, during, then=signal.SIGTERM) == 0
    wait_for_log(caplog, "session started: 'client2'")
    assert tmp_path != certificate.parent


def test_a_wrong_key_for_the_certificate_stops_the_start_before_the_network_is_used(
    real_server: Callable[..., Running],
    config_file: Callable[..., Path],
    pki_copy: Pki,
    tuns: Tuns,
    capsys: pytest.CaptureFixture[str],
    caplog: pytest.LogCaptureFixture,
) -> None:
    server = real_server()
    argv = client_argv(config_file(server.port), "--key", str(pki_copy.client("client2")[1]))
    assert run_cli(argv) == 2
    assert "do not belong together" in capsys.readouterr().err
    assert tuns.opened == []
    assert not [r for r in caplog.records if "connection from" in r.getMessage()]


# ---- 7. routes -------------------------------------------------------------------------------

IP = "/usr/sbin/ip"
ROUTE_COMMANDS = [
    f"{IP} -j -4 rule show",  # when the watch is opened: the rules of the start (T18)
    f"{IP} -j -4 route show table all",
    "open tun-test",
    f"{IP} route add 10.10.20.0/24 dev tun-test",
    f"{IP} -j -4 rule show",  # the check that the watch starts with: the rules ...
    f"{IP} -j -4 route show table all",  # ... the table ...
    f"{IP} -j -4 route get 10.10.10.1",  # ... and the kernel's answer
    f"{IP} -j -4 route get 10.10.20.1",
    "connected",
]
SERVER_WAS_TOLD = "session of 'client1' ended: the client ended it: SHUTDOWN"


def test_the_machine_is_prepared_in_this_order_and_connected_is_said_last(
    real_server: Callable[..., Running],
    config_file: Callable[..., Path],
    ip: FakeIp,
    tuns: Tuns,
    caplog: pytest.LogCaptureFixture,
) -> None:
    server = real_server()
    seen: dict[str, list[str]] = {}

    def during() -> None:
        wait_for_log(caplog, "connected to")
        seen["table"] = ip.routes_of("tun-test")

    assert run_cli(client_argv(config_file(server.port)), during, then=signal.SIGTERM) == 0
    assert ip.events == [*ROUTE_COMMANDS, "close tun-test"]
    assert seen["table"] == ["10.10.10.0/24", "10.10.20.0/24"]  # the kernel's and ours
    assert ip.routes_of("tun-test") == []  # gone with the device
    assert ip.table == [dict(r) for r in DEFAULT_TABLE]  # the table is as it was before


def test_every_command_of_the_client_has_a_time_limit_and_no_shell(
    real_server: Callable[..., Running], config_file: Callable[..., Path], ip: FakeIp
) -> None:
    server = real_server()
    code = run_cli(
        client_argv(config_file(server.port)), lambda: time.sleep(0.5), then=signal.SIGTERM
    )
    assert code == 0
    # rules, show, add, then the check: rules, show, get for the server, get for the LAN
    assert len(ip.calls) == 7
    for argv, kwargs in ip.calls:
        assert isinstance(argv, list) and kwargs["timeout"] > 0 and not kwargs.get("shell")


def test_a_wider_route_is_accepted_and_the_private_traffic_still_goes_into_the_tunnel(
    real_server: Callable[..., Running],
    config_file: Callable[..., Path],
    ip: FakeIp,
    caplog: pytest.LogCaptureFixture,
) -> None:
    ip.table.append({"dst": "10.0.0.0/8", "dev": "eth0", "flags": []})
    server = real_server()

    def during() -> None:
        wait_for_log(caplog, "connected to")

    assert run_cli(client_argv(config_file(server.port)), during, then=signal.SIGTERM) == 0
    assert ip.events[: len(ROUTE_COMMANDS)] == ROUTE_COMMANDS


LAN_PART: Route = {"dst": "10.10.20.128/25", "gateway": "198.51.100.1", "dev": "eth0", "flags": []}
TUNNEL_NET: Route = {"dst": "10.10.10.0/24", "dev": "eth1", "scope": "link", "flags": []}


@pytest.mark.parametrize(
    ("route", "sentence"),
    [
        (
            LAN_PART,
            "cannot route 10.10.20.0/24 into the tunnel: this machine already has a route to "
            "10.10.20.128/25 on eth0, which could send traffic for 10.10.20.0/24 around the VPN, "
            "unencrypted",
        ),
        (
            TUNNEL_NET,
            "cannot route 10.10.10.0/24 into the tunnel: this machine already has a route to "
            "10.10.10.0/24 on eth1, which could send traffic for 10.10.10.0/24 around the VPN, "
            "unencrypted",
        ),
    ],
    ids=["a part of the LAN", "the tunnel network"],
)
def test_a_route_that_would_win_against_ours_stops_the_start_before_the_device_exists(
    real_server: Callable[..., Running],
    config_file: Callable[..., Path],
    ip: FakeIp,
    tuns: Tuns,
    caplog: pytest.LogCaptureFixture,
    capsys: pytest.CaptureFixture[str],
    route: Route,
    sentence: str,
) -> None:
    ip.table.append(route)
    server = real_server()
    assert run_cli(client_argv(config_file(server.port))) == 1
    assert capsys.readouterr().err == f"busvpn: error: {sentence}\n"  # one sentence, no traceback
    # Nothing opened, added or asked: the rules of the start, and the table.
    assert ip.events == [f"{IP} -j -4 rule show", f"{IP} -j -4 route show table all"]
    assert tuns.opened == [] and messages(caplog, "connected to") == []
    wait_for_log(caplog, SERVER_WAS_TOLD)  # not a lost connection


def test_a_policy_rule_that_overrides_our_route_ends_the_start_and_nothing_is_left(
    real_server: Callable[..., Running],
    config_file: Callable[..., Path],
    ip: FakeIp,
    tuns: Tuns,
    caplog: pytest.LogCaptureFixture,
    capsys: pytest.CaptureFixture[str],
) -> None:
    ip.policy = {"10.10.20.1": "eth0"}  # `ip rule add to 10.10.20.0/24 lookup 100`, in effect
    server = real_server()
    assert run_cli(client_argv(config_file(server.port))) == 1
    assert capsys.readouterr().err == (
        "busvpn: error: the kernel would send packets for 10.10.20.1 through eth0, not through "
        "tun-test: a policy rule or another VPN overrides our route, or our route is gone\n"
    )
    assert tuns.opened[0].closed
    assert ip.table == [dict(r) for r in DEFAULT_TABLE]  # no route of ours, default untouched
    assert "connected" not in ip.events and messages(caplog, "connected to") == []
    wait_for_log(caplog, SERVER_WAS_TOLD)


def test_a_route_that_cannot_be_added_ends_the_start_and_the_device_is_removed(
    real_server: Callable[..., Running],
    config_file: Callable[..., Path],
    ip: FakeIp,
    tuns: Tuns,
    caplog: pytest.LogCaptureFixture,
    capsys: pytest.CaptureFixture[str],
) -> None:
    command = f"{IP} route add 10.10.20.0/24 dev tun-test"
    ip.broken = {"route add": done([IP], stderr="RTNETLINK answers: File exists\n", code=2)}
    server = real_server()
    assert run_cli(client_argv(config_file(server.port))) == 1
    assert (
        capsys.readouterr().err
        == f"busvpn: error: '{command}' failed: RTNETLINK answers: File exists\n"
    )
    assert tuns.opened[0].closed and ip.routes_of("tun-test") == []
    assert "connected" not in ip.events
    wait_for_log(caplog, SERVER_WAS_TOLD)


@pytest.mark.parametrize(
    ("trouble", "sentence"),
    [
        (FileNotFoundError(2, "No such file or directory"), f"{IP} does not exist. Install"),
        (subprocess.TimeoutExpired([IP], 5.0), "route show table all' did not finish within 5 s"),
        (done([IP], "this is not JSON"), "did not print the JSON that we expect"),
    ],
    ids=["missing", "hangs", "not JSON"],
)
def test_an_ip_that_does_not_work_stops_the_start_before_the_device_exists(
    real_server: Callable[..., Running],
    config_file: Callable[..., Path],
    ip: FakeIp,
    tuns: Tuns,
    caplog: pytest.LogCaptureFixture,
    capsys: pytest.CaptureFixture[str],
    trouble: BaseException | subprocess.CompletedProcess[str],
    sentence: str,
) -> None:
    ip.broken = {"route show": trouble}
    server = real_server()
    assert run_cli(client_argv(config_file(server.port))) == 1
    err = capsys.readouterr().err
    assert sentence in err and err.count("\n") == 1
    assert tuns.opened == [] and messages(caplog, "connected to") == []
    wait_for_log(caplog, SERVER_WAS_TOLD)


def test_an_ip_that_cannot_list_the_rules_stops_the_client_before_it_logs_in(
    real_server: Callable[..., Running],
    config_file: Callable[..., Path],
    ip: FakeIp,
    tuns: Tuns,
    caplog: pytest.LogCaptureFixture,
    capsys: pytest.CaptureFixture[str],
) -> None:
    # Fail closed: without the rules of the start there is nothing to compare with later.
    ip.broken = {"rule show": done([IP], stderr="boom\n", code=1)}
    server = real_server()
    assert run_cli(client_argv(config_file(server.port))) == 1
    assert capsys.readouterr().err == f"busvpn: error: '{IP} -j -4 rule show' failed: boom\n"
    assert ip.events == [f"{IP} -j -4 rule show"]  # nothing else was asked, opened or added
    assert tuns.opened == [] and messages(caplog, "connected to") == []
    assert ip.netlink is not None and ip.netlink.closed  # and the socket of the watch is closed


def client_help(capsys: pytest.CaptureFixture[str]) -> str:
    """`busvpn client --help` on one line, so that the wrapping of the text does not matter."""
    with pytest.raises(SystemExit):
        cli.main(["client", "--help"])
    return " ".join(capsys.readouterr().out.split())


def test_the_help_names_the_routes_among_the_failures_of_exit_code_1(
    capsys: pytest.CaptureFixture[str],
) -> None:
    assert (
        "1 another failure, for example the TUN device cannot be opened, "
        "or a route or a policy rule of this machine would send private traffic around the VPN "
        "(also one that appears while the client runs: it ends at once, and the traffic is "
        "not protected after that)"
    ) in client_help(capsys)


def test_the_help_says_that_busy_ends_the_client_only_at_the_first_attempt(
    capsys: pytest.CaptureFixture[str],
) -> None:
    # D35. Whoever reads exit code 4 must not expect it from a client that has been connected.
    out = client_help(capsys)
    assert (
        'busy (at the first attempt only: once the client has been connected, "busy" means '
        "that another client took its place, and the client tries again)"
    ) in out


def test_the_help_says_that_every_end_after_a_connection_tells_the_traffic_is_not_protected(
    capsys: pytest.CaptureFixture[str],
) -> None:
    assert (
        "after the client has been connected, every end (also exit code 0) says that the tunnel "
        "is gone: the traffic for the private networks is then not protected, it leaves "
        "unencrypted by the default route"
    ) in client_help(capsys)


# ---- 8. keepalive and dead peer detection -----------------------------------------------------

# The real times are 5 s and 15 s. The tests use a twentieth of them. The loop reads the two
# constants of busvpn.session at the moment of each decision, so patching them is enough.
INTERVAL, DEAD = 0.2, 0.6


@pytest.fixture
def short_heartbeat(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(session_module, "KEEPALIVE_INTERVAL", INTERVAL)
    monkeypatch.setattr(session_module, "DEAD_AFTER", DEAD)


def keepalives_while(talking: threading.Event, then_close: bool = False) -> Behaviour:
    """A server that logs the client in and, as long as `talking` is set, sends a KEEPALIVE
    every INTERVAL. It reads what the client sends, into `received`, and sends nothing else."""

    def behave(script: Scripted, sock: socket.socket) -> None:
        tls = script.handshake(sock)
        tls.sendall(welcome_frame())
        tls.settimeout(0.02)
        decoder, next_keepalive = FrameDecoder(), time.monotonic()
        while True:
            if talking.is_set() and time.monotonic() >= next_keepalive:
                tls.sendall(encode(FrameType.KEEPALIVE))
                next_keepalive += INTERVAL
            try:
                chunk = tls.recv(4096)
            except TimeoutError:
                continue
            if not chunk:
                return
            script.received += decoder.feed(chunk)

    return behave


def keepalives_received(server: Scripted) -> int:
    return sum(kind is FrameType.KEEPALIVE for kind, _ in list(server.received))


def test_an_idle_client_sends_a_keepalive_every_interval_and_stays_connected(
    short_heartbeat: None,
    scripted: Callable[..., Scripted],
    config_file: Callable[..., Path],
    caplog: pytest.LogCaptureFixture,
) -> None:
    talking = threading.Event()
    talking.set()
    server = scripted(keepalives_while(talking))

    def during() -> None:
        wait_for_log(caplog, "connected to")
        time.sleep(2.5 * DEAD)  # long enough to end a client that does not send its keepalives
        # 1.5 s at one keepalive per INTERVAL are 7 or 8; the limits allow for a late one.
        assert 5 <= keepalives_received(server) <= 9
        assert {kind for kind, _ in server.received} == {FrameType.KEEPALIVE}

    assert run_cli(client_argv(config_file(server.port)), during, then=signal.SIGTERM) == 0
    assert "connection lost" not in caplog.text


def test_a_server_that_goes_silent_ends_the_session_after_the_dead_time_and_the_client_goes_on(
    short_heartbeat: None,
    scripted: Callable[..., Scripted],
    config_file: Callable[..., Path],
    tuns: Tuns,
    caplog: pytest.LogCaptureFixture,
) -> None:
    server = scripted(says(welcome_frame()))  # logs in, then says nothing, for ever
    times: list[float] = []

    def during() -> None:
        wait_for_log(caplog, "connected to")
        times.append(time.monotonic())
        wait_for_log(caplog, "the connection ended")
        times.append(time.monotonic())

    # The end of the session is no end of the program (D32): the client keeps its device and
    # connects again. It was an exit with code 3 before.
    assert run_cli(client_argv(config_file(server.port)), during, then=signal.SIGTERM) == 0
    ended = messages(caplog, "the connection ended")[0]
    assert "connection lost: nothing has arrived from the server for" in ended
    assert "the network or the server is probably down" in ended
    assert DEAD - 0.1 <= times[1] - times[0] <= DEAD + 1.0  # not at once, and not much later
    assert len(tuns.opened) == 1  # the same device is used until the end
    # What this side did while it waited: a KEEPALIVE per interval, and a goodbye at the end, in
    # case only the way back was cut and the server can still read it.
    assert keepalives_received(server) >= 2
    wait_until(
        lambda: server.received[-1:] == [(FrameType.CLOSE, bytes([CloseReason.SHUTDOWN]))],
        "the goodbye after the dead time",
    )


def test_a_server_that_sends_something_now_and_then_is_never_dead(
    short_heartbeat: None,
    scripted: Callable[..., Scripted],
    config_file: Callable[..., Path],
    caplog: pytest.LogCaptureFixture,
) -> None:
    # Not only KEEPALIVE counts: a DATA frame is a sign of life too. One every 0.4 s is more than
    # DEAD allows between two frames of 0.6 s, with no keepalive among them.
    packet = ipv4_packet(SERVER_IP, CLIENT_IP)
    server = scripted(says(welcome_frame(), *[data(packet)] * 4))  # a frame per 0.2 s

    def during() -> None:
        wait_for_log(caplog, "connected to")
        time.sleep(0.9)

    assert run_cli(client_argv(config_file(server.port)), during, then=signal.SIGTERM) == 0
    assert "connection lost" not in caplog.text


def test_a_client_that_sends_data_needs_no_keepalive(
    short_heartbeat: None,
    scripted: Callable[..., Scripted],
    config_file: Callable[..., Path],
    tuns: Tuns,
    caplog: pytest.LogCaptureFixture,
) -> None:
    # A DATA frame says "I am alive" as well as a KEEPALIVE does. A packet every 0.1 s is faster
    # than the interval of 0.2 s, so the client has no reason to add a frame of its own.
    talking = threading.Event()
    talking.set()
    server = scripted(keepalives_while(talking))

    def during() -> None:
        wait_for_log(caplog, "connected to")
        for ident in range(10):
            tuns.tun.inject(ipv4_packet(CLIENT_IP, SERVER_IP, ident=ident))
            time.sleep(0.1)
        wait_until(lambda: len(server.received) >= 10, "the packets at the server")

    assert run_cli(client_argv(config_file(server.port)), during, then=signal.SIGTERM) == 0
    kinds = [kind for kind, _ in server.received]
    assert kinds.count(FrameType.DATA) == 10
    # A keepalive that falls between the login and the first packet is allowed. Without the
    # rule there would be one every 0.2 s: five or more.
    assert kinds.count(FrameType.KEEPALIVE) <= 1


class Frozen:
    """A client that is stopped between two steps, and a server that keeps sending."""

    def __init__(self, monkeypatch: pytest.MonkeyPatch) -> None:
        self.freezer = Freezer(monkeypatch, client_module.Client, client_module)
        self.talking = threading.Event()
        self.talking.set()


@pytest.fixture
def frozen(monkeypatch: pytest.MonkeyPatch) -> Frozen:
    return Frozen(monkeypatch)


def test_a_client_that_was_frozen_for_a_minute_reads_the_waiting_keepalives_before_it_judges(
    short_heartbeat: None,
    frozen: Frozen,
    scripted: Callable[..., Scripted],
    config_file: Callable[..., Path],
    caplog: pytest.LogCaptureFixture,
) -> None:
    # The client is stopped (SIGSTOP, a laptop that sleeps). The server goes on and its keepalives
    # wait in the socket. When the client continues, its clock says that 60 s have passed since
    # the last frame. By the clock alone the server is dead; the waiting frames say it is not.
    server = scripted(keepalives_while(frozen.talking))

    def during() -> None:
        wait_for_log(caplog, "connected to")
        frozen.freezer.freeze()
        time.sleep(3 * INTERVAL)  # three or more keepalives pile up
        frozen.freezer.thaw(away=60.0)
        time.sleep(2 * DEAD)  # and the session is alive afterwards
        assert "connection lost" not in caplog.text

    assert run_cli(client_argv(config_file(server.port)), during, then=signal.SIGTERM) == 0


def test_a_client_that_was_frozen_and_finds_nothing_waiting_ends_the_session(
    short_heartbeat: None,
    frozen: Frozen,
    scripted: Callable[..., Scripted],
    config_file: Callable[..., Path],
    caplog: pytest.LogCaptureFixture,
    capsys: pytest.CaptureFixture[str],
) -> None:
    # The same freeze, but the server has said nothing: the control for the test above. Without
    # it that test would pass for a client that never ends a session at all.
    server = scripted(keepalives_while(frozen.talking))

    def during() -> None:
        wait_for_log(caplog, "connected to")
        frozen.talking.clear()
        time.sleep(INTERVAL)  # what was on its way has arrived, and the client has read it
        frozen.freezer.freeze()
        time.sleep(3 * INTERVAL)
        frozen.freezer.thaw(away=60.0)
        wait_for_log(caplog, "the connection ended")

    assert run_cli(client_argv(config_file(server.port)), during, then=signal.SIGTERM) == 0
    # The silence is what the client's clock says: the 60 s of the freeze and a little more.
    assert re.search(r"nothing has arrived from the server for 6\d s", caplog.text)


def test_the_loop_sleeps_until_the_next_moment_and_does_not_spin(
    short_heartbeat: None,
    scripted: Callable[..., Scripted],
    config_file: Callable[..., Path],
    caplog: pytest.LogCaptureFixture,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    steps = [0]
    real_step = client_module.Client._step

    def counting_step(client: client_module.Client) -> None:
        steps[0] += 1
        real_step(client)

    monkeypatch.setattr(client_module.Client, "_step", counting_step)
    talking = threading.Event()
    talking.set()
    server = scripted(keepalives_while(talking))

    def during() -> None:
        wait_for_log(caplog, "connected to")
        started = steps[0]
        time.sleep(1.5)
        # One step per keepalive sent, one per keepalive received, and a few more: about 16. A loop
        # that does not sleep until the next moment would take thousands (select() with 0).
        assert steps[0] - started < 40, f"{steps[0] - started} steps in 1.5 s"
        assert steps[0] - started >= 7  # it did wake up for the keepalives

    assert run_cli(client_argv(config_file(server.port)), during, then=signal.SIGTERM) == 0
    assert keepalives_received(server) >= 5


# ---- 9. the connection breaks and the client connects again ------------------------------------
#
# D32: once connected, the client keeps its device and routes, holds private traffic back, and
# tries again after 1, 2, 4 ... s, unless the real server said no. The tests use a twentieth of
# the pauses. A test that expects "connected again" ends the client with SIGTERM.


@pytest.fixture
def quick_retries(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(client_module, "RETRY_FIRST", 0.05)
    monkeypatch.setattr(client_module, "RETRY_LONGEST", 0.2)


def pauses(caplog: pytest.LogCaptureFixture) -> list[float]:
    """The pauses that the client announced, in order: "next attempt in 0.05 s"."""
    return [float(m.split()[3]) for m in messages(caplog, "next attempt in")]


def logs_in_and_breaks() -> Behaviour:
    """A server that logs the client in and then breaks the connection without a CLOSE frame."""
    return says(welcome_frame(), then="close")


def logs_in_and_stays() -> Behaviour:
    return says(welcome_frame())


def test_the_pauses_between_attempts_double_to_the_longest_and_stay_there() -> None:
    backoff = client_module.Backoff()
    assert [backoff.next() for _ in range(8)] == [1, 2, 4, 8, 16, 30, 30, 30]


def test_a_server_that_is_stopped_and_started_again_gets_the_client_back_on_the_same_device(
    quick_retries: None,
    real_server: Callable[..., Running],
    config_file: Callable[..., Path],
    tuns: Tuns,
    ip: FakeIp,
    caplog: pytest.LogCaptureFixture,
) -> None:
    server = real_server()
    to_lan = ipv4_packet(CLIENT_IP, LAN_IP, ident=1)
    seen: dict[str, list[str]] = {}
    restarted: list[Running] = []

    def during() -> None:
        wait_for_log(caplog, "connected to")
        seen["connected"] = list(ip.events)
        server.stop()
        wait_for_log(caplog, "attempt 1 failed: cannot reach the server")
        assert not tuns.tun.closed  # the device stays, and with it its routes
        seen["interrupted"] = list(ip.events)
        restarted.append(real_server(server.port))
        wait_for_log(caplog, "connected again after")
        seen["again"] = list(ip.events)
        tuns.tun.inject(to_lan)
        wait_until(lambda: restarted[0].tun.written == [to_lan], "the packet at the new server")

    assert run_cli(client_argv(config_file(server.port)), during, then=signal.SIGTERM) == 0
    # Not one command and not one device in between: what the client built at the first login is
    # what carries the traffic after the third.
    assert seen["interrupted"] == seen["connected"] == seen["again"]
    assert len(tuns.opened) == 1 and tuns.opened[0].closed
    assert ip.events[-1] == f"close {tuns.opened[0].name}"
    assert len(messages(caplog, "connected to")) == 1  # "connected again" is a line of its own
    # The story, one line each.
    ended = messages(caplog, "the connection ended: the server is shutting down")
    assert len(ended) == 1 and "Traffic for the tunnel is held back" in ended[0]
    assert "tun-test and its routes stay" in ended[0]
    # One line: how long, and what the new handshake negotiated. No repeat of the start block.
    assert re.fullmatch(
        r"connected again after \d+ s without a tunnel, TLSv1\.3 TLS_\w+",
        messages(caplog, "connected again")[0],
    )
    assert any(m.startswith("attempt 1 failed: cannot reach the server") for m in caplog.messages)


def test_the_pauses_follow_the_row_and_a_login_starts_it_again(
    quick_retries: None,
    real_server: Callable[..., Running],
    config_file: Callable[..., Path],
    caplog: pytest.LogCaptureFixture,
) -> None:
    server = real_server()
    seen: dict[str, list[float]] = {}

    def during() -> None:
        wait_for_log(caplog, "connected to")
        server.stop()
        wait_until(lambda: len(pauses(caplog)) >= 4, "four pauses without a server")
        again = real_server(server.port)
        wait_for_log(caplog, "connected again after")
        seen["first row"] = pauses(caplog)
        again.stop()  # the second interruption
        wait_until(
            lambda: len(pauses(caplog)) > len(seen["first row"]), "a pause of the second row"
        )

    assert run_cli(client_argv(config_file(server.port)), during, then=signal.SIGTERM) == 0
    first = seen["first row"]
    assert first[:4] == [0.05, 0.1, 0.2, 0.2]  # doubled, and never more than the longest
    assert set(first[4:]) <= {0.2}
    assert pauses(caplog)[len(first)] == 0.05  # a login ended the row: the next one starts anew


def test_the_client_really_waits_for_the_pause_that_it_announces(
    quick_retries: None,
    real_server: Callable[..., Running],
    config_file: Callable[..., Path],
    caplog: pytest.LogCaptureFixture,
) -> None:
    server = real_server()

    def during() -> None:
        wait_for_log(caplog, "connected to")
        server.stop()
        wait_until(lambda: len(messages(caplog, "attempt ")) >= 5, "five failed attempts")

    assert run_cli(client_argv(config_file(server.port)), during, then=signal.SIGTERM) == 0
    ended = next(r.created for r in caplog.records if "the connection ended" in r.getMessage())
    failed = [r.created for r in caplog.records if r.getMessage().startswith("attempt ")]
    announced = pauses(caplog)
    # A refused connect takes no time, so each failure comes one pause after the one before it,
    # and the first one comes one pause after the end of the session.
    assert failed[0] - ended >= announced[0] - 0.01
    for before, after, pause in zip(failed, failed[1:], announced[1:], strict=False):
        assert after - before >= pause - 0.01


def test_a_login_that_breaks_at_once_does_not_make_the_pauses_longer(
    quick_retries: None,
    scripted: Callable[..., Scripted],
    config_file: Callable[..., Path],
    tuns: Tuns,
    caplog: pytest.LogCaptureFixture,
) -> None:
    # Three logins, each followed by a break. The price is one attempt per RETRY_FIRST, at most.
    server = scripted(*[logs_in_and_breaks()] * 3, logs_in_and_stays())

    def during() -> None:
        wait_until(lambda: len(messages(caplog, "connected again")) == 3, "three new logins")

    assert run_cli(client_argv(config_file(server.port)), during, then=signal.SIGTERM) == 0
    assert pauses(caplog) == [0.05, 0.05, 0.05]
    assert len(tuns.opened) == 1


def test_the_old_connection_is_closed_and_told_before_the_next_attempt(
    quick_retries: None,
    scripted: Callable[..., Scripted],
    config_file: Callable[..., Path],
    caplog: pytest.LogCaptureFixture,
) -> None:
    # The server takes its connections one after the other: it accepts the second only when the
    # behaviour for the first has returned, and that one returns when the client closes. A client
    # that kept the old socket until after the new connection would wait for a handshake that
    # does not come, and the attempt would fail.
    server = scripted(says(welcome_frame(), close_frame(CloseReason.SHUTDOWN)), logs_in_and_stays())

    def during() -> None:
        wait_for_log(caplog, "connected again after")

    assert run_cli(client_argv(config_file(server.port)), during, then=signal.SIGTERM) == 0
    assert not messages(caplog, "attempt 1 failed")
    assert server.connections[0] == [(FrameType.CLOSE, bytes([CloseReason.SHUTDOWN]))]


# What the real server can say at a reconnect, and what the client then says. Every one of them
# ends the program with code 4 (D32): the server said it, after a completed handshake. BUSY is not
# among them (D35): it is a place that another client holds for now, and it has its own tests.
CHANGED_TUNNEL = "after the reconnect the server offers another tunnel"
ANOTHER_MTU = encode(
    FrameType.WELCOME,
    Welcome(IPv4Interface(f"{CLIENT_IP}/24"), IPv4Address(SERVER_IP), 1300).pack(),
)


@pytest.mark.parametrize(
    ("answer", "sentence"),
    [
        (says(close_frame(CloseReason.REPLACED)), "replaced this connection"),
        (says(close_frame(CloseReason.PROTOCOL_ERROR)), "the server reports a protocol error"),
        (
            says(data(ipv4_packet(SERVER_IP, CLIENT_IP)), welcome_frame()),
            "the server broke the protocol: DATA frame before WELCOME",
        ),
        (says(welcome_frame(), b"\x63\x00\x00"), "the server broke the protocol: unknown frame"),
        (says(ANOTHER_MTU), f"{CHANGED_TUNNEL} (MTU 1300 instead of 1400)"),
        (
            says(welcome_frame(f"{CLIENT_IP}/25")),
            f"{CHANGED_TUNNEL} (address 10.10.10.2/25 instead of",
        ),
        (says(welcome_frame(server="10.10.10.3")), f"{CHANGED_TUNNEL} (server address 10.10.10.3"),
        (says(welcome_frame("10.10.30.2/24", "10.10.30.1")), "(address 10.10.30.2/24 instead of"),
    ],
    ids=[
        "replaced",
        "protocol error",
        "data before welcome",
        "garbage after welcome",
        "another MTU",
        "another prefix",
        "another server address",
        "another network",
    ],
)
def test_the_real_server_saying_no_at_a_reconnect_ends_the_program_with_code_4(
    quick_retries: None,
    scripted: Callable[..., Scripted],
    config_file: Callable[..., Path],
    tuns: Tuns,
    caplog: pytest.LogCaptureFixture,
    capsys: pytest.CaptureFixture[str],
    answer: Behaviour,
    sentence: str,
) -> None:
    server = scripted(logs_in_and_breaks(), answer)
    assert run_cli(client_argv(config_file(server.port))) == FINAL
    err = capsys.readouterr().err
    assert sentence in err and err.count("\n") == 1  # one sentence, no traceback
    if CHANGED_TUNNEL in sentence:
        assert "must be started again" in err
    assert len(tuns.opened) == 1 and tuns.opened[0].closed  # the device is removed at the end
    assert pauses(caplog) == [0.05]  # one pause and no second attempt after the answer
    assert_the_tunnel_is_gone(caplog, tuns, logging.ERROR)


def test_a_certificate_that_was_revoked_during_the_interruption_ends_the_program_with_code_4(
    quick_retries: None,
    real_server: Callable[..., Running],
    config_file: Callable[..., Path],
    pki_copy: Pki,
    tuns: Tuns,
    caplog: pytest.LogCaptureFixture,
    capsys: pytest.CaptureFixture[str],
) -> None:
    server = real_server()

    def during() -> None:
        wait_for_log(caplog, "connected to")
        server.stop()
        pki_copy.run("revoke.sh", "client1")
        real_server(server.port)  # reads the CRL again for every connection (D14)

    assert run_cli(client_argv(config_file(server.port)), during) == FINAL
    assert (
        capsys.readouterr().err
        == "busvpn: error: The peer refused our certificate: it has been revoked.\n"
    )
    assert len(tuns.opened) == 1 and tuns.opened[0].closed
    assert_the_tunnel_is_gone(caplog, tuns, logging.ERROR)


def is_busy(script: Scripted, sock: socket.socket) -> None:
    """What the real server says to a client that comes while the place is taken: BUSY, at once."""
    tls = script.handshake(sock)
    tls.sendall(close_frame(CloseReason.BUSY))
    script.listen_until_the_end(tls)


def test_busy_at_a_reconnect_is_a_passing_state_and_the_device_and_the_routes_stay(
    quick_retries: None,
    scripted: Callable[..., Scripted],
    config_file: Callable[..., Path],
    tuns: Tuns,
    ip: FakeIp,
    caplog: pytest.LogCaptureFixture,
    capsys: pytest.CaptureFixture[str],
) -> None:
    # D35: another client took the place while this one was cut off. The place is free again
    # when that one goes, and until then the traffic must be held back, not sent in the clear.
    server = scripted(logs_in_and_breaks(), is_busy, is_busy, logs_in_and_stays())
    seen: dict[str, list[str]] = {}

    def during() -> None:
        wait_for_log(caplog, "connected to")
        seen["connected"] = list(ip.events)
        wait_for_log(caplog, "attempt 2 failed")
        assert not tuns.tun.closed
        seen["busy"] = list(ip.events)
        wait_for_log(caplog, "connected again after")
        seen["again"] = list(ip.events)

    assert run_cli(client_argv(config_file(server.port)), during, then=signal.SIGTERM) == 0
    # Not one command and not one device in between: the routes of the first login carry the
    # traffic again after the third.
    assert seen["connected"] == seen["busy"] == seen["again"]
    assert len(tuns.opened) == 1 and tuns.opened[0].closed
    busy = "the server is busy, another client is connected"
    assert messages(caplog, "attempt ") == [
        f"attempt 1 failed: {busy}",
        f"attempt 2 failed: {busy}",
    ]
    assert pauses(caplog) == [0.05, 0.1, 0.2]  # a pause before every attempt, the row doubles
    assert "Traceback" not in capsys.readouterr().err
    # The tunnel was not gone at any time before the signal, so the sentence comes once, at the
    # end, as the user's own wish (INFO).
    assert_the_tunnel_is_gone(caplog, tuns, logging.INFO)


def test_a_place_that_stays_taken_is_asked_for_by_the_row_of_pauses_and_the_longest_is_kept(
    monkeypatch: pytest.MonkeyPatch,
    scripted: Callable[..., Scripted],
    config_file: Callable[..., Path],
    tuns: Tuns,
    caplog: pytest.LogCaptureFixture,
) -> None:
    # The real constants with a clock that does not run: the pause between two attempts is
    # written down and takes no time. The connect, the handshake and WELCOME wait as they do.
    waited: list[float] = []
    real_wait = client_module._wait

    def wait(
        watch: routes.RouteWatch,
        seconds: float,
        source: socket.socket | link_module.Link | None = None,
        events: int = selectors.EVENT_READ,
    ) -> bool:
        if source is not None:
            return real_wait(watch, seconds, source, events)
        waited.append(seconds)
        return False

    monkeypatch.setattr(client_module, "_wait", wait)
    # Seven times BUSY, then a login that breaks at once (the row starts anew), then a login.
    server = scripted(
        logs_in_and_breaks(), *[is_busy] * 7, logs_in_and_breaks(), logs_in_and_stays()
    )

    def during() -> None:
        wait_until(lambda: len(messages(caplog, "connected again")) == 2, "two new logins")

    assert run_cli(client_argv(config_file(server.port)), during, then=signal.SIGTERM) == 0
    assert waited == [1, 2, 4, 8, 16, 30, 30, 30, 1]
    assert len(messages(caplog, "attempt ")) == 7
    assert len(tuns.opened) == 1


def test_busy_after_welcome_at_the_first_login_is_a_passing_state_as_well(
    quick_retries: None,
    scripted: Callable[..., Scripted],
    config_file: Callable[..., Path],
    tuns: Tuns,
    caplog: pytest.LogCaptureFixture,
) -> None:
    # The real server says BUSY only instead of WELCOME. This is the rule of D35 that is not
    # about the place: after a session has existed, BUSY is never what ends the program.
    server = scripted(says(welcome_frame(), close_frame(CloseReason.BUSY)), logs_in_and_stays())

    def during() -> None:
        wait_for_log(caplog, "connected again after")

    assert run_cli(client_argv(config_file(server.port)), during, then=signal.SIGTERM) == 0
    assert messages(caplog, "the connection ended: the server is busy")
    assert len(tuns.opened) == 1


def test_client2_that_took_the_place_during_the_interruption_is_waited_for_and_client1_returns(
    real_server: Callable[..., Running],
    held_sessions: Callable[[int, str], ssl.SSLSocket],
    config_file: Callable[..., Path],
    tuns: Tuns,
    ip: FakeIp,
    caplog: pytest.LogCaptureFixture,
    capsys: pytest.CaptureFixture[str],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    # One second per pause: after the first failed attempt there is time to let client2 in.
    monkeypatch.setattr(client_module, "RETRY_FIRST", 1.0)
    monkeypatch.setattr(client_module, "RETRY_LONGEST", 1.0)
    server = real_server()
    to_lan = ipv4_packet(CLIENT_IP, LAN_IP, ident=1)
    seen: dict[str, list[str]] = {}
    restarted: list[Running] = []

    def during() -> None:
        wait_for_log(caplog, "connected to")
        seen["connected"] = list(ip.events)
        server.stop()
        wait_for_log(caplog, "attempt 1 failed")
        restarted.append(real_server(server.port))
        client2 = held_sessions(server.port, "client2")
        wait_for_log(caplog, "the server is busy")  # said by the real server, to client1
        assert not tuns.tun.closed
        seen["busy"] = list(ip.events)
        client2.close()  # client2 goes, and the real server frees the place
        wait_for_log(caplog, "connected again after")
        tuns.tun.inject(to_lan)
        wait_until(lambda: restarted[0].tun.written == [to_lan], "the packet at the server")

    assert run_cli(client_argv(config_file(server.port)), during, then=signal.SIGTERM) == 0
    assert seen["connected"] == seen["busy"]  # the device and its routes were there all the time
    assert len(tuns.opened) == 1
    assert "Traceback" not in capsys.readouterr().err
    assert_the_tunnel_is_gone(caplog, tuns, logging.INFO)


def test_a_tun_device_that_fails_after_the_login_ends_the_program_and_says_the_tunnel_is_gone(
    scripted: Callable[..., Scripted],
    config_file: Callable[..., Path],
    tuns: Tuns,
    caplog: pytest.LogCaptureFixture,
    capsys: pytest.CaptureFixture[str],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from busvpn.tun import TunError

    server = scripted(logs_in_and_stays())

    def broken() -> bytes:
        raise TunError("cannot read from TUN device tun-test: Input/output error")

    def during() -> None:
        wait_for_log(caplog, "connected to")
        monkeypatch.setattr(tuns.tun, "read", broken)
        tuns.tun.inject(ipv4_packet(CLIENT_IP, LAN_IP))

    assert run_cli(client_argv(config_file(server.port)), during) == 1
    err = capsys.readouterr().err
    assert err == "busvpn: error: cannot read from TUN device tun-test: Input/output error\n"
    assert tuns.opened[0].closed
    assert_the_tunnel_is_gone(caplog, tuns, logging.ERROR)


def forged_alert(script: Scripted, sock: socket.socket) -> None:
    """Whoever is on the path can answer a ClientHello with a plaintext alert, for example
    "certificate revoked" (fatal, 44), before any key exists (D32, T13 F5). Nothing proves who
    sent it."""
    sock.settimeout(TIMEOUT)
    sock.recv(4096)  # the ClientHello
    sock.sendall(bytes.fromhex("15 03 03 00 02 02 2c"))
    sock.close()


def damaged_record_after_login(script: Scripted, sock: socket.socket) -> None:
    tls = script.handshake(sock)
    tls.sendall(welcome_frame())
    time.sleep(0.2)
    # A record of the right shape that does not decrypt. Sent below the TLS layer of `tls`.
    socket.socket.sendall(tls, b"\x17\x03\x03\x00\x20" + bytes(32))
    script.listen_until_the_end(tls)


@pytest.mark.usefixtures("short_limits")
@pytest.mark.parametrize(
    ("trouble", "sentence"),
    [
        (
            forged_alert,
            "received the TLS alert SSLV3_ALERT_CERTIFICATE_REVOKED during the TLS handshake",
        ),
        (with_a_certificate_of("wrong-name"), "does not match the configured server name"),
        (with_a_certificate_of("rogue-ca"), "not issued by our root CA"),
        (only_tls_12, "needs a peer that speaks TLS 1.3"),
        (not_tls_at_all, "TLS error during the TLS handshake"),
        (silent_tcp, "the TLS handshake did not finish within 0.5 s"),
        (finishes_tls_and_says_nothing, "the server sent no WELCOME within 0.5 s"),
        (says(then="close"), "connection lost: the peer ended the connection while reading"),
        (says(then="reset"), "connection lost: reset by the peer"),
        (says(close_frame(CloseReason.SHUTDOWN)), "the server is shutting down"),
    ],
    ids=[
        "forged alert",
        "wrong server name",
        "foreign CA",
        "TLS 1.2 only",
        "not TLS",
        "silent TCP",
        "no WELCOME",
        "break without CLOSE",
        "reset",
        "SHUTDOWN",
    ],
)
def test_what_anybody_on_the_network_can_cause_is_retried_with_its_reason_in_the_log(
    quick_retries: None,
    scripted: Callable[..., Scripted],
    config_file: Callable[..., Path],
    tuns: Tuns,
    caplog: pytest.LogCaptureFixture,
    trouble: Behaviour,
    sentence: str,
) -> None:
    server = scripted(logs_in_and_breaks(), trouble, logs_in_and_stays())

    def during() -> None:
        wait_for_log(caplog, "connected again after")

    assert run_cli(client_argv(config_file(server.port)), during, then=signal.SIGTERM) == 0
    failed = messages(caplog, "attempt 1 failed: ")
    assert len(failed) == 1 and sentence in failed[0], caplog.text
    assert len(tuns.opened) == 1  # the same device before, during and after


def test_a_forged_alert_is_not_reported_as_a_refusal_by_the_server(
    quick_retries: None,
    scripted: Callable[..., Scripted],
    config_file: Callable[..., Path],
    caplog: pytest.LogCaptureFixture,
) -> None:
    server = scripted(logs_in_and_breaks(), forged_alert, logs_in_and_stays())

    def during() -> None:
        wait_for_log(caplog, "connected again after")

    assert run_cli(client_argv(config_file(server.port)), during, then=signal.SIGTERM) == 0
    failed = messages(caplog, "attempt 1 failed: ")[0]
    assert "it is not proven that the server sent it" in failed
    assert "refused" not in failed  # not a word about what the server did or did not accept


def test_a_forged_alert_at_the_first_attempt_ends_with_code_3_and_blames_nobody(
    scripted: Callable[..., Scripted],
    config_file: Callable[..., Path],
    tuns: Tuns,
    capsys: pytest.CaptureFixture[str],
) -> None:
    server = scripted(forged_alert)
    assert run_cli(client_argv(config_file(server.port))) == RETRY
    err = capsys.readouterr().err
    assert "received the TLS alert" in err and "not proven that the server sent it" in err
    assert "refused" not in err
    assert tuns.opened == []


def reset_before_the_tls_handshake() -> socket.socket:
    """A TCP socket, connected, whose peer has reset the connection and the reset has arrived.
    That is what the client holds when the peer resets between connect() and wrap_socket(). The
    wait is for the kernel's report (POLLERR), so the test does not race."""
    with socket.create_server(("127.0.0.1", 0)) as listener:
        plain = socket.create_connection(listener.getsockname(), timeout=TIMEOUT)
        peer, _ = listener.accept()
    peer.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack("ii", 1, 0))
    peer.close()
    poller = select.poll()
    poller.register(plain, select.POLLIN)
    events = [flags for _, flags in poller.poll(TIMEOUT * 1000)]
    assert events and events[0] & select.POLLERR, "the reset did not arrive"
    return plain


def the_peer_resets_the_connection_of_try(monkeypatch: pytest.MonkeyPatch, number: int) -> None:
    """The `number`th TCP connection of the client (1 is the first login) is the one from
    reset_before_the_tls_handshake(). The others are real."""
    real = client_module._tcp_connect
    count = 0

    def tcp_connect(watch: object, address: tuple[str, int]) -> socket.socket:
        nonlocal count
        count += 1
        return reset_before_the_tls_handshake() if count == number else real(watch, address)  # type: ignore[arg-type]

    monkeypatch.setattr(client_module, "_tcp_connect", tcp_connect)


def test_a_reset_between_connect_and_the_tls_handshake_is_retried_like_any_other_loss(
    quick_retries: None,
    monkeypatch: pytest.MonkeyPatch,
    scripted: Callable[..., Scripted],
    config_file: Callable[..., Path],
    tuns: Tuns,
    caplog: pytest.LogCaptureFixture,
    capsys: pytest.CaptureFixture[str],
) -> None:
    server = scripted(logs_in_and_breaks(), logs_in_and_stays())  # attempt 1 never gets so far
    the_peer_resets_the_connection_of_try(monkeypatch, 2)

    def during() -> None:
        wait_for_log(caplog, "connected again after")

    assert run_cli(client_argv(config_file(server.port)), during, then=signal.SIGTERM) == 0
    assert messages(caplog, "attempt 1 failed: ") == [
        "attempt 1 failed: connection lost before the TLS handshake: Connection reset by peer"
    ]
    assert len(tuns.opened) == 1  # the same device before, during and after
    assert "Traceback" not in capsys.readouterr().err


def test_a_reset_between_connect_and_the_tls_handshake_at_the_first_attempt_ends_with_code_3(
    monkeypatch: pytest.MonkeyPatch,
    scripted: Callable[..., Scripted],
    config_file: Callable[..., Path],
    tuns: Tuns,
    capsys: pytest.CaptureFixture[str],
) -> None:
    server = scripted()  # the client never gets to it
    the_peer_resets_the_connection_of_try(monkeypatch, 1)
    assert run_cli(client_argv(config_file(server.port))) == RETRY
    err = capsys.readouterr().err
    assert (
        err == "busvpn: error: connection lost before the TLS handshake: Connection reset by peer\n"
    )
    assert tuns.opened == []


class StubbornContext:
    """Stands in for the SSLContext: wrap_socket() fails with `error` and leaves the plain
    socket as it was, as a failure before the descriptor was taken over would."""

    def __init__(self, error: BaseException) -> None:
        self.error = error

    def wrap_socket(self, sock: socket.socket, **options: Any) -> ssl.SSLSocket:
        raise self.error


@pytest.mark.parametrize(
    "error",
    [
        pytest.param(
            ConnectionResetError(errno.ECONNRESET, "Connection reset by peer"), id="OSError"
        ),
        pytest.param(KeyboardInterrupt(), id="signal"),
    ],
)
def test_the_plain_socket_is_closed_when_the_tls_socket_cannot_be_made(
    monkeypatch: pytest.MonkeyPatch, error: BaseException
) -> None:
    plain, other = socket.socketpair()
    monkeypatch.setattr(client_module, "_tcp_connect", lambda watch, address: plain)
    config = SimpleNamespace(server="127.0.0.1", port=1, server_name=SERVER_NAME)
    with other:
        try:
            client_module._connect(config, StubbornContext(error), None)  # type: ignore[arg-type]
        except client_module.LinkClosed as end:
            assert isinstance(error, OSError) and not end.final
            assert "connection lost before the TLS handshake" in str(end)
        except KeyboardInterrupt:
            assert isinstance(error, KeyboardInterrupt)
        else:
            pytest.fail("_connect() returned a link")
        assert plain.fileno() == -1  # closed, and not left to the garbage collector


def test_a_damaged_record_after_login_is_retried_like_any_other_loss(
    quick_retries: None,
    scripted: Callable[..., Scripted],
    config_file: Callable[..., Path],
    tuns: Tuns,
    caplog: pytest.LogCaptureFixture,
    capsys: pytest.CaptureFixture[str],
) -> None:
    server = scripted(damaged_record_after_login, logs_in_and_stays())

    def during() -> None:
        wait_for_log(caplog, "connected again after")

    assert run_cli(client_argv(config_file(server.port)), during, then=signal.SIGTERM) == 0
    ended = messages(caplog, "the connection ended: TLS error while reading")
    assert len(ended) == 1
    assert len(tuns.opened) == 1
    assert "Traceback" not in capsys.readouterr().err


def test_packets_that_were_queued_while_the_tunnel_was_down_are_thrown_away_not_sent(
    quick_retries: None,
    scripted: Callable[..., Scripted],
    config_file: Callable[..., Path],
    tuns: Tuns,
    caplog: pytest.LogCaptureFixture,
) -> None:
    release = threading.Event()

    def second_login_when_released(script: Scripted, sock: socket.socket) -> None:
        release.wait(TIMEOUT)  # the client has a TCP connection and waits for the handshake
        logs_in_and_stays()(script, sock)

    server = scripted(logs_in_and_breaks(), second_login_when_released)
    stale = [ipv4_packet(CLIENT_IP, LAN_IP, ident=ident) for ident in (1, 2, 3)]
    fresh = ipv4_packet(CLIENT_IP, LAN_IP, ident=9)

    def during() -> None:
        wait_for_log(caplog, "the connection ended")
        for packet in stale:  # what applications send into the dead tunnel
            tuns.tun.inject(packet)
        release.set()
        wait_for_log(caplog, "connected again after")
        tuns.tun.inject(fresh)  # the control: the tunnel works, so it must arrive
        wait_until(lambda: len(server.connections[1]) >= 1, "the fresh packet at the server")

    assert run_cli(client_argv(config_file(server.port)), during, then=signal.SIGTERM) == 0
    assert messages(caplog, "3 packets were thrown away") != []
    assert [p for kind, p in server.connections[1] if kind is FrameType.DATA] == [fresh]


def test_a_hung_server_at_a_reconnect_costs_one_time_limit_and_then_the_row_goes_on(
    quick_retries: None,
    short_limits: None,
    scripted: Callable[..., Scripted],
    config_file: Callable[..., Path],
    caplog: pytest.LogCaptureFixture,
) -> None:
    # It accepts the TCP connection and says nothing, twice. Each attempt ends after the limit
    # of its phase, and the pauses between them still grow.
    server = scripted(logs_in_and_breaks(), silent_tcp, silent_tcp, logs_in_and_stays())

    def during() -> None:
        wait_for_log(caplog, "connected again after")

    started = time.monotonic()
    assert run_cli(client_argv(config_file(server.port)), during, then=signal.SIGTERM) == 0
    assert len(messages(caplog, "attempt ")) == 2
    assert pauses(caplog)[:2] == [0.05, 0.1]
    assert time.monotonic() - started >= 2 * SHORT  # the limits were really waited for


def test_a_long_outage_keeps_the_pauses_at_the_longest_and_the_client_still_gets_back(
    quick_retries: None,
    real_server: Callable[..., Running],
    config_file: Callable[..., Path],
    caplog: pytest.LogCaptureFixture,
) -> None:
    server = real_server()

    def during() -> None:
        wait_for_log(caplog, "connected to")
        server.stop()
        wait_until(lambda: len(messages(caplog, "attempt ")) >= 8, "eight failed attempts")
        real_server(server.port)
        wait_for_log(caplog, "connected again after")

    assert run_cli(client_argv(config_file(server.port)), during, then=signal.SIGTERM) == 0
    assert set(pauses(caplog)[4:]) == {0.2}  # it stays at the longest


# ---- 10. signals during an interruption and in the set-up ------------------------------------
#
# Section 4 has the phases of the first login and of the session. Here: the pause, the phases of
# a later attempt, the set-up of the device, and a program that was started with SIGINT ignored.


def asked_to_stop_within(
    seconds: float, argv: list[str], during: Callable[[], None], number: signal.Signals
) -> None:
    started = time.monotonic()
    assert run_cli(argv, during, then=number) == 0
    assert time.monotonic() - started < seconds


@pytest.mark.parametrize("number", [signal.SIGINT, signal.SIGTERM])
def test_a_signal_ends_the_pause_between_attempts_at_once(
    monkeypatch: pytest.MonkeyPatch,
    scripted: Callable[..., Scripted],
    config_file: Callable[..., Path],
    tuns: Tuns,
    caplog: pytest.LogCaptureFixture,
    capsys: pytest.CaptureFixture[str],
    number: signal.Signals,
) -> None:
    monkeypatch.setattr(client_module, "RETRY_FIRST", 30.0)
    server = scripted(logs_in_and_breaks())
    stopped_at: list[float] = []

    def during() -> None:
        wait_for_log(caplog, "next attempt in 30 s")
        time.sleep(0.2)
        stopped_at.append(time.monotonic())

    assert run_cli(client_argv(config_file(server.port)), during, then=number) == 0
    assert time.monotonic() - stopped_at[0] < 1  # not after the 30 s of the pause
    assert "Traceback" not in capsys.readouterr().err
    assert tuns.opened[0].closed
    assert messages(caplog, "stopped on request")
    # The user's own wish, but the device is gone and the traffic is not protected: INFO (D35).
    assert_the_tunnel_is_gone(caplog, tuns, logging.INFO)


@pytest.mark.parametrize("number", [signal.SIGINT, signal.SIGTERM])
def test_a_signal_ends_the_handshake_of_a_later_attempt_at_once(
    quick_retries: None,
    scripted: Callable[..., Scripted],
    config_file: Callable[..., Path],
    tuns: Tuns,
    caplog: pytest.LogCaptureFixture,
    capsys: pytest.CaptureFixture[str],
    number: signal.Signals,
) -> None:
    accepted = threading.Event()

    def silent_and_noted(script: Scripted, sock: socket.socket) -> None:
        accepted.set()
        silent_tcp(script, sock)

    server = scripted(logs_in_and_breaks(), silent_and_noted)
    stopped_at: list[float] = []

    def during() -> None:
        assert accepted.wait(TIMEOUT)
        time.sleep(0.2)  # the client is in the handshake, which has 10 s
        stopped_at.append(time.monotonic())

    assert run_cli(client_argv(config_file(server.port)), during, then=number) == 0
    assert time.monotonic() - stopped_at[0] < 1
    assert "Traceback" not in capsys.readouterr().err
    assert tuns.opened[0].closed


@pytest.mark.parametrize("number", [signal.SIGINT, signal.SIGTERM])
def test_a_signal_ends_the_wait_for_welcome_of_a_later_attempt_and_says_goodbye(
    quick_retries: None,
    scripted: Callable[..., Scripted],
    config_file: Callable[..., Path],
    tuns: Tuns,
    capsys: pytest.CaptureFixture[str],
    number: signal.Signals,
) -> None:
    accepted = threading.Event()

    def silent_after_tls(script: Scripted, sock: socket.socket) -> None:
        tls = script.handshake(sock)
        accepted.set()
        script.listen_until_the_end(tls)

    server = scripted(logs_in_and_breaks(), silent_after_tls)
    stopped_at: list[float] = []

    def during() -> None:
        assert accepted.wait(TIMEOUT)
        time.sleep(0.2)
        stopped_at.append(time.monotonic())

    assert run_cli(client_argv(config_file(server.port)), during, then=number) == 0
    assert time.monotonic() - stopped_at[0] < 1
    assert "Traceback" not in capsys.readouterr().err
    wait_until(lambda: server.connections[1], "the goodbye")
    assert server.connections[1] == [(FrameType.CLOSE, bytes([CloseReason.SHUTDOWN]))]
    assert tuns.opened[0].closed


@pytest.mark.parametrize("number", [signal.SIGINT, signal.SIGTERM])
def test_a_signal_ends_the_connect_of_a_later_attempt_at_once(
    quick_retries: None,
    monkeypatch: pytest.MonkeyPatch,
    scripted: Callable[..., Scripted],
    config_file: Callable[..., Path],
    tuns: Tuns,
    caplog: pytest.LogCaptureFixture,
    capsys: pytest.CaptureFixture[str],
    number: signal.Signals,
) -> None:
    # A connect that never completes, as with a cut WAN. (The first attempt has a test with a
    # real full queue in section 4, and the lab cuts the real WAN.)
    real_connect = client_module._connect
    attempts: list[int] = []
    entered = threading.Event()

    def connect(config: object, ctx: ssl.SSLContext, watch: object) -> object:
        attempts.append(1)
        if len(attempts) == 1:
            return real_connect(config, ctx, watch)  # type: ignore[arg-type]
        entered.set()
        time.sleep(30)
        raise AssertionError("the signal did not end the connect")

    monkeypatch.setattr(client_module, "_connect", connect)
    server = scripted(logs_in_and_breaks())
    stopped_at: list[float] = []

    def during() -> None:
        assert entered.wait(TIMEOUT)
        time.sleep(0.1)
        stopped_at.append(time.monotonic())

    assert run_cli(client_argv(config_file(server.port)), during, then=number) == 0
    assert time.monotonic() - stopped_at[0] < 1
    assert "Traceback" not in capsys.readouterr().err
    assert tuns.opened[0].closed


@pytest.mark.parametrize("number", [signal.SIGINT, signal.SIGTERM])
def test_a_signal_during_the_set_up_ends_the_client_and_removes_the_device(
    monkeypatch: pytest.MonkeyPatch,
    real_server: Callable[..., Running],
    config_file: Callable[..., Path],
    tuns: Tuns,
    caplog: pytest.LogCaptureFixture,
    capsys: pytest.CaptureFixture[str],
    number: signal.Signals,
) -> None:
    entered = threading.Event()

    def slow_add_routes(name: str, networks: object) -> None:
        entered.set()
        time.sleep(30)  # a command that takes long
        raise AssertionError("the signal did not end the set-up")

    monkeypatch.setattr(client_module.routes, "add_routes", slow_add_routes)
    server = real_server()
    stopped_at: list[float] = []

    def during() -> None:
        assert entered.wait(TIMEOUT)
        time.sleep(0.1)
        stopped_at.append(time.monotonic())

    assert run_cli(client_argv(config_file(server.port)), during, then=number) == 0
    assert time.monotonic() - stopped_at[0] < 1
    assert "Traceback" not in capsys.readouterr().err
    assert tuns.opened[0].closed  # the device and its routes are gone
    assert messages(caplog, "connected to") == []
    wait_for_log(caplog, "session of 'client1' ended: the client ended it: SHUTDOWN")  # told


@pytest.mark.parametrize("number", [signal.SIGINT, signal.SIGTERM])
def test_a_program_started_with_sigint_ignored_still_ends_on_either_signal(
    config_file: Callable[..., Path],
    tuns: Tuns,
    capsys: pytest.CaptureFixture[str],
    number: signal.Signals,
) -> None:
    # A job that a non-interactive shell starts in the background has SIGINT ignored, and
    # Python then leaves it ignored. The program sets its own handlers.
    signal.signal(signal.SIGINT, signal.SIG_IGN)
    with full_backlog() as port:
        asked_to_stop_within(2, client_argv(config_file(port)), lambda: time.sleep(0.3), number)
    assert "Traceback" not in capsys.readouterr().err


def test_the_first_signal_raises_and_every_later_one_does_nothing() -> None:
    client_module.end_on_signal()
    with pytest.raises(KeyboardInterrupt):
        signal.raise_signal(signal.SIGTERM)
    # The clean-up runs now. A second signal, of either kind, must not interrupt it.
    try:
        signal.raise_signal(signal.SIGINT)
        signal.raise_signal(signal.SIGTERM)
    except KeyboardInterrupt:
        pytest.fail("a second signal interrupted the clean-up")


def test_a_signal_during_the_clean_up_after_the_server_said_no_is_no_traceback(
    scripted: Callable[..., Scripted],
    config_file: Callable[..., Path],
    tuns: Tuns,
    capsys: pytest.CaptureFixture[str],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    # The program ends because the server said BUSY. While the link is closed, a signal arrives.
    server = scripted(says(close_frame(CloseReason.BUSY)))
    real_close = client_module.Link.close

    def close_and_get_signalled(
        self: client_module.Link, reason: CloseReason | None = None
    ) -> None:
        signal.raise_signal(signal.SIGTERM)
        real_close(self, reason)

    monkeypatch.setattr(client_module.Link, "close", close_and_get_signalled)
    # The signal wins: the user asked for the end, and the clean-up that it cut is only a goodbye.
    assert run_cli(client_argv(config_file(server.port))) == 0
    assert "Traceback" not in capsys.readouterr().err


# ---- 11. the routes are watched while the client runs (D33) ----------------------------------
#
# A route that appears while the client runs can lead private traffic around the tunnel (an
# injected route, TunnelVision). The fake kernel (FakeIp) reports every change of its table on a
# fake netlink socket, and the client has to end at once, in whatever state it is in: carrying
# packets, in the pause between attempts, in connect(), waiting for the handshake or for WELCOME.

FAST = 1.0  # seconds from the change to the closed device: far less than any pause or time limit
HOST_ROUTE: Route = {"dst": "10.10.20.2", "gateway": "198.51.100.1", "dev": "eth0", "flags": []}
SAME_AS_OURS: Route = {
    "dst": "10.10.20.0/24",
    "gateway": "198.51.100.1",
    "dev": "eth0",
    "flags": [],
}


def prepended(ip: FakeIp) -> None:
    ip.table.insert(0, SAME_AS_OURS)
    ip.reported()


def a_policy_rule(ip: FakeIp) -> None:
    ip.policy["10.10.20.1"] = "eth0"
    ip.reported()


ICMP_RULE: Rule = {"priority": 100, "src": "all", "ipproto": "icmp", "table": "100"}
ADDED_ICMP = "a policy rule was added: pref 100 ipproto icmp lookup 100"


AROUND_THE_TUNNEL = [
    pytest.param(
        lambda ip: ip.appears(HOST_ROUTE), "a route to 10.10.20.2/32 on eth0", id="one host"
    ),
    pytest.param(
        lambda ip: ip.appears({**HOST_ROUTE, "dst": "10.10.20.0/25"}),
        "a route to 10.10.20.0/25 on eth0",
        id="a part of the LAN",
    ),
    pytest.param(
        lambda ip: ip.appears(SAME_AS_OURS), "a route to 10.10.20.0/24 on eth0", id="appended"
    ),
    pytest.param(prepended, "a route to 10.10.20.0/24 on eth0", id="prepended"),
    pytest.param(
        lambda ip: ip.appears({**HOST_ROUTE, "dst": "10.10.10.1"}),
        "a route to 10.10.10.1/32 on eth0",
        id="the server",
    ),
    pytest.param(
        lambda ip: ip.appears({"dst": "10.10.20.0/25", "type": "blackhole", "flags": []}),
        "a route to 10.10.20.0/25 (blackhole)",
        id="blackhole",
    ),
    pytest.param(
        lambda ip: ip.appears(
            {
                "dst": "10.10.20.0/25",
                "flags": [],
                "nexthops": [{"dev": "tun-test", "flags": []}, {"dev": "eth0", "flags": []}],
            }
        ),
        "a route to 10.10.20.0/25 on eth0, tun-test",
        id="multipath",
    ),
    pytest.param(
        a_policy_rule,
        "packets for 10.10.20.1 through eth0, not through tun-test",
        id="a policy rule",
    ),
    pytest.param(
        lambda ip: ip.disappears("10.10.20.0/24"),
        "packets for 10.10.20.1 through eth0, not through tun-test",
        id="our route deleted",
    ),
    pytest.param(
        lambda ip: ip.device_down("tun-test"),
        "packets for 10.10.10.1 through eth0, not through tun-test",
        id="the device down",
    ),
    # T18: what `route get` for one address does not show. The routes of every table are read,
    # and the policy rules of the start are compared with the rules of now.
    pytest.param(
        lambda ip: ip.appears({**HOST_ROUTE, "table": "100"}),
        "a route to 10.10.20.2/32 on eth0 in table 100",
        id="one host in table 100",
    ),
    pytest.param(
        lambda ip: ip.appears({"type": "prohibit", "dst": "10.10.20.3", "flags": []}),
        "a route to 10.10.20.3/32 (prohibit)",
        id="prohibit for one host",
    ),
    pytest.param(
        lambda ip: ip.rule_appears(ICMP_RULE),
        "a policy rule was added: pref 100 ipproto icmp lookup 100",
        id="a rule for the protocol",
    ),
    pytest.param(
        lambda ip: ip.rule_appears(
            {"priority": 100, "src": "all", "dst": "10.10.20.2", "dstlen": 31, "table": "100"}
        ),
        "a policy rule was added: pref 100 to 10.10.20.2/31 lookup 100",
        id="a rule for a range without the first host",
    ),
    pytest.param(
        lambda ip: ip.rule_disappears(ip.rules[1]),
        "a policy rule was removed: pref 32766 lookup main",
        id="a rule removed",
    ),
]


def says_why_the_vpn_stopped(err: str, sentence: str) -> bool:
    """One line: the route or the address and where it leads, and what that means."""
    return (
        err.count("\n") == 1
        and err.startswith("busvpn: error: ")
        and sentence in err
        and err.endswith(f"{STOPPED}\n")
    )


def ends_at_once(ip_change: Callable[[], None], tuns: Tuns) -> Callable[[], None]:
    """The `during` of a run: change the routes, and wait for the client to close its device."""

    def during() -> None:
        wait_until(lambda: tuns.opened, "the device")
        started = time.monotonic()
        ip_change()
        wait_until(lambda: tuns.opened[0].closed, "the client to close its device")
        assert time.monotonic() - started < FAST

    return during


@pytest.mark.parametrize(("change", "sentence"), AROUND_THE_TUNNEL)
def test_a_route_around_the_tunnel_ends_the_client_that_is_carrying_packets(
    real_server: Callable[..., Running],
    config_file: Callable[..., Path],
    ip: FakeIp,
    tuns: Tuns,
    caplog: pytest.LogCaptureFixture,
    capsys: pytest.CaptureFixture[str],
    change: Callable[[FakeIp], None],
    sentence: str,
) -> None:
    server = real_server()

    def during() -> None:
        wait_for_log(caplog, "connected to")
        ends_at_once(lambda: change(ip), tuns)()

    code = run_cli(client_argv(config_file(server.port)), during, then=signal.SIGTERM)
    assert code == 1
    assert says_why_the_vpn_stopped(capsys.readouterr().err, sentence)
    assert tuns.opened[0].closed and len(tuns.opened) == 1
    wait_for_log(caplog, SERVER_WAS_TOLD)  # the link was up, so the server heard it
    # The message of the error says that the tunnel is gone, and the log does not say it again.
    assert messages(caplog, "The VPN has stopped") == []


def test_a_route_that_appears_in_the_pause_ends_the_client_at_once_not_after_the_pause(
    monkeypatch: pytest.MonkeyPatch,
    scripted: Callable[..., Scripted],
    config_file: Callable[..., Path],
    ip: FakeIp,
    tuns: Tuns,
    caplog: pytest.LogCaptureFixture,
    capsys: pytest.CaptureFixture[str],
) -> None:
    monkeypatch.setattr(client_module, "RETRY_FIRST", 30.0)
    server = scripted(logs_in_and_breaks())

    def during() -> None:
        wait_for_log(caplog, "next attempt in 30 s")
        ends_at_once(lambda: ip.appears(HOST_ROUTE), tuns)()

    code = run_cli(client_argv(config_file(server.port)), during, then=signal.SIGTERM)
    assert code == 1
    assert says_why_the_vpn_stopped(capsys.readouterr().err, "a route to 10.10.20.2/32 on eth0")


def connect_hangs_from(monkeypatch: pytest.MonkeyPatch, first_hanging: int) -> SimpleNamespace:
    """From the TCP connection number `first_hanging` on, connect() never completes, as for a host
    that does not answer. `connecting` is set when the client starts such a connect, `made` has
    the sockets. Only the client's view of the socket module is changed."""
    connecting = threading.Event()
    made: list[socket.socket] = []

    class Hanging(socket.socket):
        def __init__(self) -> None:
            super().__init__(socket.AF_INET, socket.SOCK_STREAM)
            self.listen(1)  # a listening socket is never writable

        def connect_ex(self, address: object) -> int:
            connecting.set()
            return errno.EINPROGRESS

    def make(*args: int) -> socket.socket:
        made.append(socket.socket(*args) if len(made) + 1 < first_hanging else Hanging())
        return made[-1]

    names = ("AF_INET", "SOCK_STREAM", "SOL_SOCKET", "SO_ERROR")
    module = SimpleNamespace(socket=make, **{name: getattr(socket, name) for name in names})
    monkeypatch.setattr(client_module, "socket", module)
    return SimpleNamespace(connecting=connecting, made=made)


def test_a_route_that_appears_while_connect_is_waiting_ends_the_client_at_once(
    quick_retries: None,
    monkeypatch: pytest.MonkeyPatch,
    scripted: Callable[..., Scripted],
    config_file: Callable[..., Path],
    ip: FakeIp,
    tuns: Tuns,
    capsys: pytest.CaptureFixture[str],
) -> None:
    connecting = connect_hangs_from(monkeypatch, 2).connecting  # the limit stays at 10 s
    server = scripted(logs_in_and_breaks())

    def during() -> None:
        assert connecting.wait(TIMEOUT), "the client did not try to connect again"
        ends_at_once(lambda: ip.appears(HOST_ROUTE), tuns)()

    code = run_cli(client_argv(config_file(server.port)), during, then=signal.SIGTERM)
    assert code == 1
    assert says_why_the_vpn_stopped(capsys.readouterr().err, "a route to 10.10.20.2/32 on eth0")


@pytest.mark.parametrize(
    "error",
    [KeyboardInterrupt(), routes.RouteError("a route around the tunnel")],
    ids=["a signal", "the watch"],
)
def test_a_connect_that_is_ended_while_it_waits_closes_its_socket(
    monkeypatch: pytest.MonkeyPatch, error: BaseException
) -> None:
    hanging = connect_hangs_from(monkeypatch, 1)

    def ended(*args: object) -> bool:
        raise error

    monkeypatch.setattr(client_module, "_wait", ended)
    with pytest.raises(type(error)):
        client_module._tcp_connect(None, ("127.0.0.1", 9))  # type: ignore[arg-type]
    assert hanging.connecting.is_set()
    assert [sock.fileno() for sock in hanging.made] == [-1]  # closed, not left to the collector


@pytest.mark.parametrize(
    "stuck",
    [
        pytest.param(silent_tcp, id="the handshake"),
        pytest.param(finishes_tls_and_says_nothing, id="WELCOME"),
    ],
)
def test_a_route_that_appears_while_an_attempt_waits_ends_the_client_at_once(
    quick_retries: None,
    scripted: Callable[..., Scripted],
    config_file: Callable[..., Path],
    ip: FakeIp,
    tuns: Tuns,
    capsys: pytest.CaptureFixture[str],
    stuck: Behaviour,
) -> None:
    server = scripted(logs_in_and_breaks(), stuck)  # the time limits stay at 10 s

    def during() -> None:
        wait_until(lambda: len(server.connections) == 2, "the second attempt")
        time.sleep(0.3)  # it has gone on to wait for the server
        ends_at_once(lambda: ip.appears(HOST_ROUTE), tuns)()

    code = run_cli(client_argv(config_file(server.port)), during, then=signal.SIGTERM)
    assert code == 1
    assert says_why_the_vpn_stopped(capsys.readouterr().err, "a route to 10.10.20.2/32 on eth0")


def test_before_the_device_exists_the_messages_are_read_away_and_nothing_is_checked(
    short_limits: None,
    scripted: Callable[..., Scripted],
    config_file: Callable[..., Path],
    ip: FakeIp,
    tuns: Tuns,
) -> None:
    server = scripted(finishes_tls_and_says_nothing)  # the first login waits for WELCOME

    def during() -> None:
        wait_until(lambda: ip.netlink is not None, "the watch")
        assert ip.netlink is not None
        ip.reported(20)
        time.sleep(0.2)
        assert not ip.netlink.readable()  # it was read, or the wait would spin
        # Nothing to protect yet: the opening has read the rules, and nothing else was asked.
        assert [argv[3:] for argv, _ in ip.calls] == [["rule", "show"]]

    assert run_cli(client_argv(config_file(server.port)), during) == RETRY
    assert tuns.opened == []


HARMLESS = [
    pytest.param(
        lambda ip: ip.table.__setitem__(0, {**DEFAULT_TABLE[0], "gateway": "192.0.2.1"}),
        id="a new default route",
    ),
    pytest.param(
        lambda ip: ip.appears({"dst": "10.0.0.0/8", "dev": "eth0", "flags": []}), id="10/8"
    ),
    pytest.param(
        lambda ip: ip.appears({"dst": "10.10.0.0/16", "dev": "eth0", "flags": []}), id="10.10/16"
    ),
    pytest.param(lambda ip: None, id="a renewal that changes nothing"),
    pytest.param(
        lambda ip: ip.appears(
            {"dst": "192.0.2.0/24", "gateway": "198.51.100.1", "dev": "eth0", "table": "100"}
        ),
        id="an unrelated route in table 100",
    ),
]


def test_a_change_that_leaves_the_networks_in_the_tunnel_ends_nothing(
    real_server: Callable[..., Running],
    config_file: Callable[..., Path],
    ip: FakeIp,
    tuns: Tuns,
    caplog: pytest.LogCaptureFixture,
) -> None:
    server = real_server()
    packet = ipv4_packet(CLIENT_IP, LAN_IP, ident=7)

    def during() -> None:
        wait_for_log(caplog, "connected to")
        for case in HARMLESS:
            case.values[0](ip)  # type: ignore[operator]
            ip.reported()
        eth0 = [r for r in ip.table if r.get("dev") == "eth0"]  # eth0 down and up again
        ip.table = [r for r in ip.table if r.get("dev") != "eth0"]
        ip.reported()
        ip.table += eth0
        ip.reported()
        for number in range(100):  # unrelated routes, as fast as possible
            ip.appears({"dst": f"172.16.{number}.0/24", "dev": "eth0", "flags": []})
            ip.disappears(f"172.16.{number}.0/24")
        wait_until(lambda: not (ip.netlink and ip.netlink.readable()), "the watch to read it all")
        tuns.tun.inject(packet)  # the session still carries packets
        wait_until(lambda: server.tun.written == [packet], "the packet at the server's device")

    assert run_cli(client_argv(config_file(server.port)), during, then=signal.SIGTERM) == 0
    assert len(messages(caplog, "routes checked")) >= 1
    assert not messages(caplog, "this machine has policy rules")  # no warning without a rule
    noisy = [r for r in caplog.records if r.name == "busvpn.routes" and r.levelno > logging.DEBUG]
    assert [r.getMessage() for r in noisy][-1].startswith("watching the routes")  # the start only
    assert len(noisy) == 2  # "route added", "watching": a flapping interface does not fill the log


def test_each_batch_of_changes_is_one_check_and_the_loop_does_not_spin(
    real_server: Callable[..., Running],
    config_file: Callable[..., Path],
    ip: FakeIp,
    caplog: pytest.LogCaptureFixture,
) -> None:
    server = real_server()

    def during() -> None:
        wait_for_log(caplog, "connected to")
        before = len(ip.calls)
        ip.reported()
        wait_until(lambda: len(ip.calls) > before, "the check")
        time.sleep(0.3)  # a loop that does not read the message would check again and again
        assert len(ip.calls) == before + 4  # rules, table, and the two addresses: one check

    assert run_cli(client_argv(config_file(server.port)), during, then=signal.SIGTERM) == 0


def test_a_route_added_between_the_first_check_and_the_loop_ends_the_client_before_any_packet_moves(
    real_server: Callable[..., Running],
    config_file: Callable[..., Path],
    ip: FakeIp,
    tuns: Tuns,
    caplog: pytest.LogCaptureFixture,
    capsys: pytest.CaptureFixture[str],
) -> None:
    server = real_server()
    packet = ipv4_packet(CLIENT_IP, LAN_IP, ident=9)

    def after_the_first_question() -> None:
        del ip.after["route get"]  # once
        ip.appears(HOST_ROUTE)  # the check has read the table: it does not see this
        tuns.opened[0].inject(packet)  # and the loop finds a packet waiting as well

    ip.after["route get"] = after_the_first_question
    assert run_cli(client_argv(config_file(server.port))) == 1
    assert says_why_the_vpn_stopped(capsys.readouterr().err, "a route to 10.10.20.2/32 on eth0")
    wait_for_log(caplog, SERVER_WAS_TOLD)
    assert server.tun.written == []  # the packet was not sent: the watch comes first


def test_a_route_added_between_the_conflict_check_and_the_routes_is_found_at_the_start(
    real_server: Callable[..., Running],
    config_file: Callable[..., Path],
    ip: FakeIp,
    tuns: Tuns,
    caplog: pytest.LogCaptureFixture,
    capsys: pytest.CaptureFixture[str],
) -> None:
    ip.after["route add"] = lambda: ip.appears(HOST_ROUTE)  # our route is added, and theirs
    server = real_server()
    assert run_cli(client_argv(config_file(server.port))) == 1
    assert capsys.readouterr().err == (
        "busvpn: error: cannot route 10.10.20.0/24 into the tunnel: this machine already has a "
        "route to 10.10.20.2/32 on eth0, which could send traffic for 10.10.20.0/24 around the "
        "VPN, unencrypted\n"
    )  # not "stopped": the VPN never ran
    assert tuns.opened[0].closed and messages(caplog, "connected to") == []
    wait_for_log(caplog, SERVER_WAS_TOLD)


def test_an_ip_that_fails_while_the_client_runs_ends_it_too(
    real_server: Callable[..., Running],
    config_file: Callable[..., Path],
    ip: FakeIp,
    tuns: Tuns,
    caplog: pytest.LogCaptureFixture,
    capsys: pytest.CaptureFixture[str],
) -> None:
    server = real_server()

    def during() -> None:
        wait_for_log(caplog, "connected to")
        ip.broken = {"route show": subprocess.TimeoutExpired([IP], 5.0)}
        ends_at_once(ip.reported, tuns)()

    assert run_cli(client_argv(config_file(server.port)), during, then=signal.SIGTERM) == 1
    assert says_why_the_vpn_stopped(
        capsys.readouterr().err, "route show table all' did not finish within"
    )


def test_a_rule_that_appears_in_the_pause_ends_the_client_at_once_not_after_the_pause(
    monkeypatch: pytest.MonkeyPatch,
    scripted: Callable[..., Scripted],
    config_file: Callable[..., Path],
    ip: FakeIp,
    tuns: Tuns,
    caplog: pytest.LogCaptureFixture,
    capsys: pytest.CaptureFixture[str],
) -> None:
    monkeypatch.setattr(client_module, "RETRY_FIRST", 30.0)
    server = scripted(logs_in_and_breaks())

    def during() -> None:
        wait_for_log(caplog, "next attempt in 30 s")
        ends_at_once(lambda: ip.rule_appears(ICMP_RULE), tuns)()

    code = run_cli(client_argv(config_file(server.port)), during, then=signal.SIGTERM)
    assert code == 1
    assert says_why_the_vpn_stopped(capsys.readouterr().err, ADDED_ICMP)


def test_a_rule_added_between_the_opening_of_the_watch_and_the_start_is_found_at_the_start(
    real_server: Callable[..., Running],
    config_file: Callable[..., Path],
    ip: FakeIp,
    tuns: Tuns,
    caplog: pytest.LogCaptureFixture,
    capsys: pytest.CaptureFixture[str],
) -> None:
    # The rules of the start are read when the watch is opened, before the login. A rule that
    # comes after that is not "there at the start", whenever it comes.
    ip.after["route add"] = lambda: ip.rule_appears(ICMP_RULE)
    server = real_server()
    assert run_cli(client_argv(config_file(server.port))) == 1
    assert capsys.readouterr().err == (
        f"busvpn: error: {ADDED_ICMP}, which could send traffic around the VPN, unencrypted\n"
    )  # not "stopped": the VPN never ran
    assert tuns.opened[0].closed and messages(caplog, "connected to") == []
    wait_for_log(caplog, SERVER_WAS_TOLD)


def test_a_rule_that_exists_when_the_client_starts_is_trusted_and_named_in_one_warning(
    quick_retries: None,
    real_server: Callable[..., Running],
    config_file: Callable[..., Path],
    ip: FakeIp,
    tuns: Tuns,
    caplog: pytest.LogCaptureFixture,
) -> None:
    ip.rule_appears(ICMP_RULE)  # as Docker or NetworkManager leave it, before the client starts
    server = real_server()
    to_lan = ipv4_packet(CLIENT_IP, LAN_IP, ident=5)
    restarted: list[Running] = []

    def during() -> None:
        wait_for_log(caplog, "connected to")
        before = len(ip.calls)
        ip.reported()
        wait_until(lambda: len(ip.calls) > before, "the check")
        time.sleep(0.3)
        assert not tuns.tun.closed  # the check found the same rules and the client goes on
        server.stop()  # and after a reconnect: the snapshot is of the run, not of a login
        wait_for_log(caplog, "attempt 1 failed: cannot reach the server")
        restarted.append(real_server(server.port))
        wait_for_log(caplog, "connected again after")
        ip.reported()
        time.sleep(0.3)
        tuns.tun.inject(to_lan)
        wait_until(lambda: restarted[0].tun.written == [to_lan], "the packet at the new server")

    assert run_cli(client_argv(config_file(server.port)), during, then=signal.SIGTERM) == 0
    assert messages(caplog, "this machine has policy rules besides local, main and default") == [
        "this machine has policy rules besides local, main and default: "
        "pref 100 ipproto icmp lookup 100. The client ends when the rules change, but it does "
        "not check where the traffic that they select goes"
    ]
    assert [r.levelname for r in caplog.records if "policy rules" in r.getMessage()] == ["WARNING"]
    reads = [argv for argv, _ in ip.calls if argv[3:5] == ["rule", "show"]]
    assert len(reads) >= 3  # the opening, the check of the start, and the checks after changes


# ---- 12. arbitrary input from the server after the login (T17b) -------------------------------
# R6, D29, D32: "everything received from the network is untrusted", also from the server whose
# certificate was checked. A scripted server logs the client in with a valid WELCOME and then sends
# anything at all, one TLS record of it (hostile_stream.py). hostile_stream.reference() says what a
# client that follows the rules does with those bytes; the examples are compared with it.
#
# The fixtures of the test are only read by the examples (hence no health check about them).
# deadline=None because an example is a whole login with threads and the time depends on the
# machine; the waits in it have their own limits.

TO_CLIENT = hostile_stream.TO_CLIENT
SENTINEL = ipv4_packet(SERVER_IP, CLIENT_IP, ident=0xBEEF)  # always passes: the last packet sent
EVERY_KIND = hostile_stream.every_kind(SERVER_IP, CLIENT_IP)  # fixed examples, see hostile_stream
# What the client says when a CLOSE does not end it. REPLACED and PROTOCOL_ERROR end it for good;
# BUSY does not, after a session has existed (D35), and SHUTDOWN never does.
GOES_ON_AFTER = {
    CloseReason.SHUTDOWN: "the server is shutting down",
    CloseReason.BUSY: "the server is busy",
}
HOSTILE_EXAMPLES = settings(
    max_examples=100, deadline=None, suppress_health_check=[HealthCheck.function_scoped_fixture]
)


def hostile_server(stream: bytes, stay: bool, logged_in: Callable[[], object]) -> Behaviour:
    """WELCOME, and when the client has opened its device (it is logged in) the stream in one TLS
    record. Then wait for the client, or close the connection without a goodbye."""

    def behave(script: Scripted, sock: socket.socket) -> None:
        tls = script.handshake(sock)
        tls.sendall(welcome_frame())
        end = time.monotonic() + TIMEOUT
        while not logged_in() and time.monotonic() < end:
            time.sleep(0.005)
        tls.sendall(stream)
        if stay:
            script.listen_until_the_end(tls)
        else:
            tls.close()

    return behave


def run_client_until(
    config: Any, ctx: ssl.SSLContext, stop_when: Callable[[], object]
) -> link_module.LinkClosed | None:
    """run_client() in this thread. Returns the LinkClosed that ended it, or None when it ended
    by the SIGTERM that a driver thread sends as soon as `stop_when()` holds. Whatever else comes
    out of the client is not caught: it is the failure that the examples look for."""
    client_module.end_on_signal()  # a second signal does nothing, so once for every run
    main = threading.get_ident()
    over = threading.Event()  # the client has ended

    def driver() -> None:
        try:
            end = time.monotonic() + TIMEOUT
            while not over.is_set() and time.monotonic() < end:
                if stop_when():
                    break
                time.sleep(0.005)
        finally:  # whatever went wrong here, the client must not be left running
            if not over.is_set():
                signal.pthread_kill(main, signal.SIGTERM)

    def too_slow(number: int, frame: object) -> None:
        raise AssertionError("the client did not end")

    signal.signal(signal.SIGALRM, too_slow)
    signal.alarm(20)
    thread = threading.Thread(target=driver, daemon=True)
    thread.start()
    try:
        client_module.run_client(config, ctx)
    except link_module.LinkClosed as end:
        return end
    finally:
        over.set()
        signal.alarm(0)
        thread.join(TIMEOUT)
    return None


def hear_hostile_server(
    config_file: Callable[..., Path],
    pki: Pki,
    tuns: Tuns,
    caplog: pytest.LogCaptureFixture,
    seen: hostile_stream.Seen,
    stream: bytes,
) -> None:
    """One example: the client logs in at a server that then sends `stream` and one good packet.
    It ends in the way that the reference says, with a reason, and nothing forbidden reaches its
    TUN device."""
    from busvpn.config import load_client_config

    stream += hostile_stream.data_frame(SENTINEL)
    want = hostile_stream.reference(stream, TO_CLIENT)
    final = want.kind == "violation" or (want.kind == "close" and want.reason not in GOES_ON_AFTER)
    mark = len(caplog.records)
    tuns.opened.clear()

    def logged(text: str) -> bool:
        return any(text in r.getMessage() for r in caplog.records[mark:])

    # The server stays until the client has said goodbye, unless the stream is cut off in the middle
    # of a frame: then it ends the connection, which is also what lets the test know that the client
    # has handled everything.
    stay = not (want.kind == "open" and not want.complete)
    script = Scripted(pki, hostile_server(stream, stay, lambda: tuns.opened))
    try:
        config = load_client_config(config_file(script.port))
        ctx = client_context(config.ca, config.cert, config.key)
        # When may the signal end the client? A client that has to end by itself gets it only if it
        # goes on, which is the fault: with a new attempt, or by handling the last packet of the
        # stream, which the client writes to the device if it reads it as a frame (so a client that
        # does not stop where the stream ends it is found at once and not after TIMEOUT, which
        # keeps a failing example and every step of its shrinking short). The others have handled
        # everything.
        stop_when: Callable[[], object]
        if final:
            stop_when = lambda: (  # noqa: E731
                logged("next attempt in") or (tuns.opened and SENTINEL in tuns.opened[0].written)
            )
        elif want.kind == "open" and want.complete:
            stop_when = lambda: (  # noqa: E731
                tuns.opened and len(tuns.opened[0].written) >= len(want.written)
            )
        else:
            stop_when = lambda: logged("the connection ended")  # noqa: E731
        end = run_client_until(config, ctx, stop_when)

        device = tuns.opened[0]
        if final:
            assert end is not None, (
                "the client went on after a final answer: with a new attempt, or it handled "
                "the frames behind the end"
            )
        assert device.closed, "the client left its device open"
        # Every end after the login says that the tunnel is gone (D35): as an error when the
        # server ended it, as information when the signal of the test did. Nothing else is an error.
        gone = [r for r in caplog.records[mark:] if r.getMessage() == STOPPED]
        assert [r.levelno for r in gone] == [logging.ERROR if final else logging.INFO]
        errors = [r for r in caplog.records[mark:] if r.levelno >= logging.ERROR]
        assert errors == (gone if final else [])
        written = list(device.written)
        hostile_stream.assert_sound(TO_CLIENT, written)
        if want.violation == "framing":  # the decoder discards the frames of that read
            assert written == []
        else:  # for a WELCOME the frames in front of it were handled
            assert written == want.written
        if final:
            assert end is not None
            assert end.final, f"not final (D32): {end}"
            assert not logged("next attempt in")
            if want.kind == "violation":
                assert "the server broke the protocol" in str(end)
                wait_until(lambda: script.received, "the goodbye")
                assert script.received == [(FrameType.CLOSE, bytes([CloseReason.PROTOCOL_ERROR]))]
        else:
            assert end is None, f"the client ended with {end}"
            if want.kind == "close":
                assert want.reason is not None
                assert logged(GOES_ON_AFTER[want.reason])
            elif want.complete:
                assert not logged("the connection ended"), "nothing in the stream may end it"
                wait_until(lambda: script.received, "the goodbye")
                assert script.received[-1] == (FrameType.CLOSE, bytes([CloseReason.SHUTDOWN]))
            else:
                assert logged("the connection ended: connection lost")
    finally:
        script.close()
    seen.record(want, written)


# The addresses that the scripted server uses for its packets: half of them the allowed ones.
SOURCES, DESTINATIONS = (
    [SERVER_IP, LAN_IP, LAN_IP, "10.10.10.3"],
    [CLIENT_IP, CLIENT_IP, "10.10.20.9"],
)


def test_frames_of_any_kind_after_the_login_write_nothing_forbidden_and_end_it_with_a_reason(
    config_file: Callable[..., Path],
    pki_copy: Pki,
    tuns: Tuns,
    caplog: pytest.LogCaptureFixture,
) -> None:
    seen = hostile_stream.Seen()

    @HOSTILE_EXAMPLES
    @hostile_stream.examples_of(EVERY_KIND)
    @given(stream=hostile_stream.frame_streams(SOURCES, DESTINATIONS))
    def examples(stream: bytes) -> None:
        hear_hostile_server(config_file, pki_copy, tuns, caplog, seen, stream)

    examples()
    # The guard against a test that proves nothing, and it is stricter than it was: the client was
    # ended by a protocol violation of either kind, by each of the four CLOSE frames (the two that
    # end it for good, and the two that do not), by a stream that is cut off in the middle of a
    # frame, and was left connected, and packets did reach the device. A fixed example gives each
    # kind in every run, the random ones only add to it.
    hostile_stream.assert_every_kind_was_seen(seen, EVERY_KIND)
    assert seen.packets_written >= 10, seen


def test_arbitrary_bytes_after_the_login_write_nothing_forbidden_and_end_it_with_a_reason(
    config_file: Callable[..., Path],
    pki_copy: Pki,
    tuns: Tuns,
    caplog: pytest.LogCaptureFixture,
) -> None:
    seen = hostile_stream.Seen()
    fixed = {kind: EVERY_KIND[kind] for kind in ("violation-framing", "open-cut")}

    @HOSTILE_EXAMPLES
    @hostile_stream.examples_of(fixed)
    @given(stream=hostile_stream.raw_streams(SOURCES, DESTINATIONS))
    def examples(stream: bytes) -> None:
        hear_hostile_server(config_file, pki_copy, tuns, caplog, seen, stream)

    examples()
    hostile_stream.assert_every_kind_was_seen(seen, fixed)  # a violation, a frame that is cut off
