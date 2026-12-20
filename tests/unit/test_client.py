"""Unit tests of busvpn.client, driven through `busvpn client` (cli.main): real TCP and real
TLS 1.3 on 127.0.0.1, a fake TUN device. No root is needed.

The other side is one of two things. The real Server class (in a thread, with a fake TUN device
of its own) answers for everything the real server does: login, BUSY, REPLACED, a refused
certificate, SHUTDOWN. A scripted server answers for what the real one never does: WELCOME with
another network, DATA before WELCOME, a silent connection, garbage, TLS 1.2 only. The test is
the one thread that runs the client, because only the main thread receives signals. What has to
happen while the client runs (a packet injected, a second client connecting) is done by a driver
thread, which then sends the signal that ends the run, or does not if the run ends by itself.

Sections: 1 login and the order of things, 2 packets, 3 how a connection ends, 4 signals in each
phase, 5 passphrase and key log, 6 certificate and key from the command line, 7 routes.

`ip` is a fake (fake_ip.FakeIp) that keeps a routing table, and the fake TUN device tells it what
the kernel does: a route for the address of the device when it opens, and the removal of every
route of the device when it closes.
"""

from __future__ import annotations

import contextlib
import logging
import os
import signal
import socket
import ssl
import struct
import subprocess
import threading
import time
from collections import deque
from collections.abc import Callable, Iterator
from dataclasses import dataclass, field
from ipaddress import IPv4Address, IPv4Interface, IPv4Network
from pathlib import Path
from typing import TYPE_CHECKING

import pytest
from fake_ip import DEFAULT_TABLE, FakeIp, Route, done

from busvpn import cli
from busvpn import client as client_module
from busvpn import link as link_module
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


@pytest.fixture(autouse=True)
def tuns(monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture, ip: FakeIp) -> Tuns:
    caplog.set_level(logging.DEBUG, logger="busvpn")
    fake = Tuns(ip)
    monkeypatch.setattr(client_module, "TunDevice", fake)
    return fake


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
def real_server(pki_copy: Pki) -> Iterator[Callable[[], Running]]:
    """real_server() -> the real Server on a free port of 127.0.0.1, with a fake TUN device."""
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

    def make() -> Running:
        tun = FakeTun()
        server = Server(config, tun)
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
    """A server that does what the test says with the one connection that it accepts.

    `received` has the frames that the client sent after the TLS handshake, in order.
    """

    def __init__(self, pki: Pki, behaviour: Behaviour) -> None:
        self.pki = pki
        self.received: list[Frame] = []
        self._behaviour = behaviour
        self._sockets: list[socket.socket] = []
        self._listener = socket.create_server(("127.0.0.1", 0))
        self.port = int(self._listener.getsockname()[1])
        threading.Thread(target=self._run, daemon=True).start()

    def _run(self) -> None:
        try:
            sock, _ = self._listener.accept()
            self._sockets.append(sock)
            self._behaviour(self, sock)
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
                self.received += decoder.feed(chunk)

    def close(self) -> None:
        self._listener.close()
        for sock in self._sockets:
            sock.close()


@pytest.fixture
def scripted(pki_copy: Pki) -> Iterator[Callable[[Behaviour], Scripted]]:
    started: list[Scripted] = []

    def start(behaviour: Behaviour) -> Scripted:
        started.append(Scripted(pki_copy, behaviour))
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
    real_server: Callable[[], Running],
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
    assert connected == [
        f"connected to 127.0.0.1:{server.port} as {CLIENT_IP}, tunnel 10.10.10.0/24, "
        f"server {SERVER_IP}, MTU {MTU}, networks behind it: 10.10.20.0/24"
    ]
    assert tuns.opened[0].closed  # the device is removed
    assert "Traceback" not in capsys.readouterr().err
    # The server was told: it did not see a lost connection.
    wait_for_log(caplog, "session of 'client1' ended: the client ended it: SHUTDOWN")


def test_the_device_is_opened_only_after_welcome_and_connected_only_after_the_device(
    scripted: Callable[[Behaviour], Scripted],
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
    real_server: Callable[[], Running],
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
    # It leaves the server a clear goodbye and not a lost connection.
    wait_for_log(caplog, "session of 'client1' ended: the client ended it: SHUTDOWN")


# ---- 2. packets ------------------------------------------------------------------------------


def test_packets_pass_both_ways_through_the_real_server(
    real_server: Callable[[], Running],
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


def test_packets_that_break_the_rules_are_dropped_and_counted_in_both_directions(
    scripted: Callable[[Behaviour], Scripted],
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
    scripted: Callable[[Behaviour], Scripted],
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
    scripted: Callable[[Behaviour], Scripted],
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
    scripted: Callable[[Behaviour], Scripted],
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
    real_server: Callable[[], Running],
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


def test_a_wrong_server_name_is_refused_before_anything_is_changed(
    real_server: Callable[[], Running],
    config_file: Callable[..., Path],
    tuns: Tuns,
    capsys: pytest.CaptureFixture[str],
) -> None:
    server = real_server()
    path = config_file(server.port, server_name='"other.bus.lab"')
    assert run_cli(client_argv(path)) == FINAL
    err = capsys.readouterr().err
    assert "The peer's certificate was refused: it does not match the configured server name" in err
    assert tuns.opened == []


def test_a_server_certificate_of_a_foreign_ca_is_refused(
    scripted: Callable[[Behaviour], Scripted],
    config_file: Callable[..., Path],
    tuns: Tuns,
    capsys: pytest.CaptureFixture[str],
) -> None:
    server = scripted(with_a_certificate_of("rogue-ca"))
    assert run_cli(client_argv(config_file(server.port))) == FINAL
    assert "not issued by our root CA" in capsys.readouterr().err
    assert tuns.opened == []


def test_busy_is_final_and_the_device_is_never_opened(
    real_server: Callable[[], Running],
    held_sessions: Callable[[int, str], ssl.SSLSocket],
    config_file: Callable[..., Path],
    tuns: Tuns,
    capsys: pytest.CaptureFixture[str],
) -> None:
    server = real_server()
    held_sessions(server.port, "client2")  # somebody else is connected
    assert run_cli(client_argv(config_file(server.port))) == FINAL
    assert (
        capsys.readouterr().err
        == "busvpn: error: the server is busy, another client is connected\n"
    )
    assert tuns.opened == []


def test_replaced_is_final_and_the_device_is_removed(
    real_server: Callable[[], Running],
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


def test_shutdown_of_the_server_is_worth_a_retry(
    real_server: Callable[[], Running],
    config_file: Callable[..., Path],
    tuns: Tuns,
    caplog: pytest.LogCaptureFixture,
    capsys: pytest.CaptureFixture[str],
) -> None:
    server = real_server()

    def during() -> None:
        wait_for_log(caplog, "connected to")
        server.stop()

    assert run_cli(client_argv(config_file(server.port)), during) == RETRY
    assert capsys.readouterr().err == "busvpn: error: the server is shutting down\n"
    assert tuns.opened[0].closed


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
    scripted: Callable[[Behaviour], Scripted],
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
    scripted: Callable[[Behaviour], Scripted],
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
def test_a_break_without_a_close_frame_is_worth_a_retry(
    scripted: Callable[[Behaviour], Scripted],
    config_file: Callable[..., Path],
    tuns: Tuns,
    capsys: pytest.CaptureFixture[str],
    then: str,
) -> None:
    server = scripted(says(welcome_frame(), then=then))
    assert run_cli(client_argv(config_file(server.port))) == RETRY
    err = capsys.readouterr().err
    assert "connection lost" in err
    assert ("reset by the peer" if then == "reset" else "no CLOSE frame") in err
    assert tuns.opened[0].closed  # the device is removed whatever the reason


def test_a_server_that_sends_data_before_welcome_is_a_protocol_violation(
    scripted: Callable[[Behaviour], Scripted],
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
    scripted: Callable[[Behaviour], Scripted],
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
    scripted: Callable[[Behaviour], Scripted],
    config_file: Callable[..., Path],
    tuns: Tuns,
) -> None:
    # /25 inside the configured /24: the kernel would route a part of the network, not all of it.
    server = scripted(says(welcome_frame("10.10.10.2/25")))
    assert run_cli(client_argv(config_file(server.port))) == FINAL
    assert tuns.opened == []


def test_a_welcome_that_is_not_valid_is_a_protocol_violation(
    scripted: Callable[[Behaviour], Scripted],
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
    scripted: Callable[[Behaviour], Scripted],
    config_file: Callable[..., Path],
    tuns: Tuns,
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


@pytest.mark.parametrize(
    ("reason", "code", "sentence"),
    [
        (CloseReason.SHUTDOWN, RETRY, "the server is shutting down"),
        (CloseReason.BUSY, FINAL, "the server is busy"),
        (CloseReason.REPLACED, FINAL, "replaced this connection"),
        (CloseReason.PROTOCOL_ERROR, FINAL, "the server reports a protocol error"),
    ],
)
@pytest.mark.parametrize("after_welcome", [False, True])
def test_every_close_reason_of_the_server_has_its_own_sentence_and_class(
    scripted: Callable[[Behaviour], Scripted],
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


def test_a_server_with_tls_12_only_is_final_and_the_sentence_says_what_is_needed(
    scripted: Callable[[Behaviour], Scripted],
    config_file: Callable[..., Path],
    tuns: Tuns,
    capsys: pytest.CaptureFixture[str],
) -> None:
    server = scripted(only_tls_12)
    assert run_cli(client_argv(config_file(server.port))) == FINAL
    err = capsys.readouterr().err
    assert "TLSV1_ALERT_PROTOCOL_VERSION" in err and "needs a peer that speaks TLS 1.3" in err
    assert tuns.opened == []


def test_a_server_that_does_not_speak_tls_is_final(
    scripted: Callable[[Behaviour], Scripted],
    config_file: Callable[..., Path],
    tuns: Tuns,
    capsys: pytest.CaptureFixture[str],
) -> None:
    server = scripted(not_tls_at_all)
    assert run_cli(client_argv(config_file(server.port))) == FINAL
    assert "needs a peer that speaks TLS 1.3" in capsys.readouterr().err
    assert tuns.opened == []


def test_the_value_that_a_reconnect_loop_reads_is_final_not_the_text(
    scripted: Callable[[Behaviour], Scripted],
    config_file: Callable[..., Path],
    real_server: Callable[[], Running],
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
    assert ending(scripted(only_tls_12).port).final is True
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
    capsys: pytest.CaptureFixture[str],
    number: signal.Signals,
) -> None:
    with full_backlog() as port:
        started = time.monotonic()
        assert run_cli(client_argv(config_file(port)), lambda: time.sleep(0.3), then=number) == 0
    assert time.monotonic() - started < 2
    assert "Traceback" not in capsys.readouterr().err
    assert tuns.opened == []


@pytest.mark.parametrize("number", [signal.SIGINT, signal.SIGTERM])
def test_a_signal_ends_a_handshake_that_is_waiting(
    scripted: Callable[[Behaviour], Scripted],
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
    scripted: Callable[[Behaviour], Scripted],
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
    real_server: Callable[[], Running],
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
    real_server: Callable[[], Running],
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
    real_server: Callable[[], Running],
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
    real_server: Callable[[], Running],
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


def test_sigterm_at_the_question_ends_the_program_like_ctrl_c(
    config_file: Callable[..., Path],
    encrypted_key: Path,
    terminal: Terminal,
    capsys: pytest.CaptureFixture[str],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    def killed_while_asking(prompt: str = "") -> str:
        signal.raise_signal(signal.SIGTERM)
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
    assert "\n  3  the connection ended, and trying again may help" in out
    assert "\n  4  the connection ended, and trying again will not help" in out


# ---- 6. certificate and key from the command line --------------------------------------------


def test_the_certificate_and_key_of_the_command_line_decide_who_the_client_is(
    real_server: Callable[[], Running],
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
    real_server: Callable[[], Running],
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
    real_server: Callable[[], Running],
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
    f"{IP} -j -4 route show",
    "open tun-test",
    f"{IP} route add 10.10.20.0/24 dev tun-test",
    f"{IP} -j -4 route get 10.10.10.1",
    f"{IP} -j -4 route get 10.10.20.1",
    "connected",
]
SERVER_WAS_TOLD = "session of 'client1' ended: the client ended it: SHUTDOWN"


def test_the_machine_is_prepared_in_this_order_and_connected_is_said_last(
    real_server: Callable[[], Running],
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
    real_server: Callable[[], Running], config_file: Callable[..., Path], ip: FakeIp
) -> None:
    server = real_server()
    code = run_cli(
        client_argv(config_file(server.port)), lambda: time.sleep(0.5), then=signal.SIGTERM
    )
    assert code == 0
    assert len(ip.calls) == 4  # show, add, get for the server, get for the LAN
    for argv, kwargs in ip.calls:
        assert isinstance(argv, list) and kwargs["timeout"] > 0 and not kwargs.get("shell")


def test_a_wider_route_is_accepted_and_the_private_traffic_still_goes_into_the_tunnel(
    real_server: Callable[[], Running],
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
    real_server: Callable[[], Running],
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
    assert ip.events == [f"{IP} -j -4 route show"]  # nothing opened, added or asked
    assert tuns.opened == [] and messages(caplog, "connected to") == []
    wait_for_log(caplog, SERVER_WAS_TOLD)  # not a lost connection


def test_a_policy_rule_that_overrides_our_route_ends_the_start_and_nothing_is_left(
    real_server: Callable[[], Running],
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
        "tun-test: a policy rule or another VPN overrides our route\n"
    )
    assert tuns.opened[0].closed
    assert ip.table == [dict(r) for r in DEFAULT_TABLE]  # no route of ours, default untouched
    assert "connected" not in ip.events and messages(caplog, "connected to") == []
    wait_for_log(caplog, SERVER_WAS_TOLD)


def test_a_route_that_cannot_be_added_ends_the_start_and_the_device_is_removed(
    real_server: Callable[[], Running],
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
        (subprocess.TimeoutExpired([IP], 5.0), "route show' did not finish within 5 s"),
        (done([IP], "this is not JSON"), "did not print the JSON that we expect"),
    ],
    ids=["missing", "hangs", "not JSON"],
)
def test_an_ip_that_does_not_work_stops_the_start_before_the_device_exists(
    real_server: Callable[[], Running],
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


def test_the_help_names_the_routes_among_the_failures_of_exit_code_1(
    capsys: pytest.CaptureFixture[str],
) -> None:
    with pytest.raises(SystemExit):
        cli.main(["client", "--help"])
    out = " ".join(capsys.readouterr().out.split())
    assert (
        "1 another failure, for example the TUN device cannot be opened, "
        "or a route of this machine would send private traffic around the VPN"
    ) in out
