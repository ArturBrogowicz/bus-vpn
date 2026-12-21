"""Unit tests of busvpn.server: real TCP and real TLS 1.3 on 127.0.0.1, a fake TUN device.

The server's loop runs in a thread and the test is the client, with blocking sockets and
timeouts, so a stall fails a test instead of hanging it. The fake TUN device has a real file
descriptor (a pipe) so that the selector can watch it. No root is needed.

Sections: 1 login and WELCOME, 2 packets, 3 one client after the other, 4 stale packets,
5 limits on connections that have not logged in, 6 errors of one connection, 7 errors that end
the program, 8 shutdown, 9 start, 10 keepalive and dead peer detection, 11 which connection is
closed to make room (per address), 12 the log under a flood, 13 arbitrary input after the login.
"""

from __future__ import annotations

import contextlib
import logging
import os
import re
import signal
import socket
import ssl
import struct
import threading
import time
from collections import deque
from collections.abc import Callable, Iterator
from dataclasses import dataclass, field, replace
from ipaddress import IPv4Address, IPv4Interface, IPv4Network
from typing import TYPE_CHECKING, Any

import hostile_stream
import pytest
from freeze import Freezer
from hypothesis import HealthCheck, given, settings

from busvpn import server as server_module
from busvpn import session as session_module
from busvpn.config import ServerConfig
from busvpn.framing import CloseReason, Frame, FrameDecoder, FrameType, Welcome, encode
from busvpn.link import OUTPUT_LIMIT
from busvpn.server import HANDSHAKE_TIMEOUT, MAX_PENDING, Server, serve
from busvpn.tls import TlsSetupError, client_context
from busvpn.tun import TunDevice, TunError

if TYPE_CHECKING:
    from conftest import Pki

SERVER_NAME = "vpn.bus.lab"
CLIENT_IP, SERVER_IP, LAN_IP = "10.10.10.2", "10.10.10.1", "10.10.20.2"
MTU = 1400
TIMEOUT = 5  # seconds; every wait in this file ends with a failure after this long


# ---- helpers: packets, a fake TUN device, waiting --------------------------------------------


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


def full_size_packet(source: str, destination: str, ident: int = 0) -> bytes:
    return ipv4_packet(source, destination, ident, size=MTU)


class FakeTun(TunDevice):
    """What the server needs from the TUN device, with a file descriptor that select() accepts.

    inject() puts a packet in the "kernel queue" and, unless told otherwise, makes the
    descriptor readable. A packet injected with readable=False can only be found by read(),
    which is what the server does when it throws away what is queued.
    """

    def __init__(self) -> None:  # no super().__init__: there is no kernel device
        self._wake_r, self._wake_w = os.pipe()
        os.set_blocking(self._wake_r, False)
        self.queue: deque[bytes] = deque()
        self.written: list[bytes] = []  # what reached the kernel
        self.error: TunError | None = None  # raised by read() and write() when set
        self.closed = False

    def fileno(self) -> int:
        return self._wake_r

    def inject(self, packet: bytes, readable: bool = True) -> None:
        self.queue.append(packet)
        if readable:
            os.write(self._wake_w, b"x")

    def read(self) -> bytes | None:
        if self.error is not None:
            raise self.error
        with contextlib.suppress(BlockingIOError):
            os.read(self._wake_r, 1)
        return self.queue.popleft() if self.queue else None

    def write(self, packet: bytes) -> bool:
        if self.error is not None:
            raise self.error
        self.written.append(packet)
        return True

    def close(self) -> None:
        if not self.closed:
            self.closed = True
            os.close(self._wake_r)
            os.close(self._wake_w)


def wait_until(condition: Callable[[], object], what: str, seconds: float = TIMEOUT) -> None:
    end = time.monotonic() + seconds
    while not condition():
        if time.monotonic() > end:
            pytest.fail(f"timeout while waiting for {what}")
        time.sleep(0.01)


def wait_for_log(
    caplog: pytest.LogCaptureFixture, text: str, count: int = 1, seconds: float = TIMEOUT
) -> logging.LogRecord:
    """Wait until `count` log records contain `text`; return the last of them."""
    found: list[logging.LogRecord] = []

    def enough() -> bool:
        found[:] = [r for r in caplog.records if text in r.getMessage()]
        return len(found) >= count

    wait_until(enough, f"{count} log record(s) with {text!r}", seconds)
    return found[-1]


def log_lines(caplog: pytest.LogCaptureFixture, text: str, level: int) -> list[str]:
    return [r.getMessage() for r in caplog.records if r.levelno == level and text in r.getMessage()]


def free_port() -> int:
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return int(sock.getsockname()[1])


def closed_by_server(sock: socket.socket, seconds: float = TIMEOUT) -> bool:
    """True if the server ends the connection within `seconds` (FIN or reset). Whatever the
    server sends first, such as a TLS alert, is read and ignored."""
    sock.settimeout(seconds)
    try:
        while sock.recv(4096):
            pass
    except ConnectionResetError:
        return True
    except TimeoutError:
        return False
    return True


# ---- helpers: a client and a running server --------------------------------------------------


class Client:
    """The client side of one TLS connection. read_frame() blocks, with a timeout."""

    def __init__(self, sock: ssl.SSLSocket) -> None:
        self.sock = sock
        self.sock.settimeout(TIMEOUT)
        self._decoder = FrameDecoder()
        self._frames: list[Frame] = []

    def read_frame(self) -> Frame:
        while not self._frames:
            data = self.sock.recv(4096)
            if not data:
                raise EOFError("the server ended the connection")
            self._frames += self._decoder.feed(data)
        return self._frames.pop(0)

    def welcome(self) -> Welcome:
        kind, payload = self.read_frame()
        assert kind is FrameType.WELCOME
        return Welcome.unpack(payload)

    def expect_close(self, reason: CloseReason) -> None:
        assert self.read_frame() == (FrameType.CLOSE, bytes([reason]))

    def send(self, frame: bytes) -> None:
        self.sock.sendall(frame)

    def is_closed(self) -> bool:
        """True when the server has ended the connection (or the TLS layer says it is over)."""
        try:
            return self.sock.recv(4096) == b""
        except (ssl.SSLError, ConnectionError):
            return True


@dataclass
class Running:
    server: Server
    tun: FakeTun
    thread: threading.Thread
    failure: list[BaseException] = field(default_factory=list)  # what run() raised

    @property
    def port(self) -> int:
        return self.server.port

    def stop(self) -> None:
        self.server.stop()
        self.thread.join(TIMEOUT)
        assert not self.thread.is_alive(), "run() did not return after stop()"


@pytest.fixture(autouse=True)
def restore_signal_handlers() -> Iterator[None]:
    """serve() and stop_on_signal() replace the handlers of the whole process."""
    numbers = (signal.SIGINT, signal.SIGTERM, signal.SIGALRM)
    saved = {n: signal.getsignal(n) for n in numbers}
    yield
    signal.alarm(0)
    for number, handler in saved.items():
        signal.signal(number, handler)


@pytest.fixture
def config(pki_copy: Pki) -> ServerConfig:
    """The server's configuration: loopback, any free port, the paths of a private PKI copy."""
    certificate, key = pki_copy.server
    return ServerConfig(
        listen=IPv4Address("127.0.0.1"),
        port=0,
        tun="tun-test",
        welcome=Welcome(IPv4Interface(f"{CLIENT_IP}/24"), IPv4Address(SERVER_IP), MTU),
        lan=(IPv4Network("10.10.20.0/24"),),
        ca=pki_copy.ca,
        cert=certificate,
        key=key,
        crl=pki_copy.crl,
    )


@pytest.fixture
def start(
    config: ServerConfig, caplog: pytest.LogCaptureFixture
) -> Iterator[Callable[..., Running]]:
    """start(handshake_timeout=...) -> a Server running in a thread. Stopped at the end."""
    caplog.set_level(logging.DEBUG, logger="busvpn")
    started: list[Running] = []

    def make(handshake_timeout: float = HANDSHAKE_TIMEOUT) -> Running:
        tun = FakeTun()
        server = Server(config, tun, handshake_timeout)
        failure: list[BaseException] = []

        def run() -> None:
            try:
                server.run()
            except BaseException as exc:  # a test looks at it, or the teardown does
                failure.append(exc)

        running = Running(server, tun, threading.Thread(target=run, daemon=True), failure)
        running.thread.start()
        started.append(running)
        return running

    yield make
    for running in started:
        running.stop()
        running.tun.close()
        assert running.failure == [], "run() raised"


@pytest.fixture
def raw(start: Callable[..., Running]) -> Iterator[Callable[[int], socket.socket]]:
    """raw(port) -> a plain TCP connection to the server, for a client that is not one."""
    sockets: list[socket.socket] = []

    def make(port: int) -> socket.socket:
        sock = socket.create_connection(("127.0.0.1", port), timeout=TIMEOUT)
        sockets.append(sock)
        return sock

    yield make
    for sock in sockets:
        sock.close()


@pytest.fixture
def connect(pki_copy: Pki) -> Iterator[Callable[..., Client]]:
    """connect(port, name="client1", context=None) -> a client with a finished TLS handshake.

    With TLS 1.3 that does not mean that the server accepted the certificate.
    """
    clients: list[Client] = []

    def make(port: int, name: str = "client1", context: ssl.SSLContext | None = None) -> Client:
        ctx = context or client_context(pki_copy.ca, *pki_copy.client(name))
        plain = socket.create_connection(("127.0.0.1", port), timeout=TIMEOUT)
        try:
            tls = ctx.wrap_socket(plain, server_hostname=SERVER_NAME)
        except BaseException:
            plain.close()
            raise
        clients.append(Client(tls))
        return clients[-1]

    yield make
    for client in clients:
        client.sock.close()


def client_to_server(
    source: str = CLIENT_IP, destination: str = SERVER_IP, ident: int = 0
) -> bytes:
    return encode(FrameType.DATA, ipv4_packet(source, destination, ident))


# ---- 1. login and WELCOME --------------------------------------------------------------------


def test_a_client_with_a_valid_certificate_gets_a_welcome_with_its_address(
    start: Callable[..., Running], connect: Callable[..., Client], caplog: pytest.LogCaptureFixture
) -> None:
    running = start()
    client = connect(running.port)
    kind, payload = client.read_frame()
    assert kind is FrameType.WELCOME
    # The wire format, written out: version 1, client 10.10.10.2, prefix 24, server 10.10.10.1,
    # MTU 1400. 15 bytes with the frame header 02 000c.
    assert payload.hex() == "010a0a0a02180a0a0a010578"
    assert Welcome.unpack(payload) == Welcome(
        IPv4Interface("10.10.10.2/24"), IPv4Address("10.10.10.1"), 1400
    )
    started = wait_for_log(caplog, "session started: 'client1'").getMessage()
    assert "TLSv1.3 TLS_" in started  # version and cipher are in this line (D15, D16)
    # The login is one line at INFO. The link's own lines are for debugging.
    assert not [r for r in caplog.records if r.name == "busvpn.link" and r.levelno >= logging.INFO]


def test_the_log_says_what_the_server_listens_on_and_what_a_client_can_reach(
    start: Callable[..., Running], caplog: pytest.LogCaptureFixture
) -> None:
    running = start()
    message = wait_for_log(caplog, "listening on").getMessage()
    assert f"127.0.0.1:{running.port}" in message
    assert "10.10.10.1, 10.10.20.0/24" in message


@pytest.mark.parametrize(
    ("label", "sentence"),
    [
        ("expired", "it has expired"),
        ("wrong-eku", "not meant for this use"),
        ("revoked", "it has been revoked"),
        ("rogue-ca", "not issued by our root CA"),
        ("no certificate", "the peer sent none"),
    ],
)
def test_a_refused_certificate_is_logged_with_the_reason_and_the_address_of_the_peer(
    start: Callable[..., Running],
    connect: Callable[..., Client],
    pki_copy: Pki,
    caplog: pytest.LogCaptureFixture,
    label: str,
    sentence: str,
) -> None:
    running = start()
    if label == "no certificate":
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        context.load_verify_locations(pki_copy.ca)
    else:
        context = client_context(pki_copy.ca, *pki_copy.bad(label))
    client = connect(running.port, context=context)  # TLS 1.3: the handshake goes through
    port = client.sock.getsockname()[1]

    warning = wait_for_log(caplog, sentence)
    assert warning.levelno == logging.WARNING
    assert f"127.0.0.1:{port}" in warning.getMessage()
    assert client.is_closed()
    assert not [r for r in caplog.records if "session started" in r.getMessage()]
    # Nothing is left over: the next client with a good certificate is served.
    connect(running.port).welcome()


# ---- 2. packets ------------------------------------------------------------------------------


def test_packets_pass_both_ways_under_the_rules_of_the_session_and_the_rest_is_counted(
    start: Callable[..., Running], connect: Callable[..., Client], caplog: pytest.LogCaptureFixture
) -> None:
    running = start()
    client = connect(running.port)
    client.welcome()

    # Client to TUN: to the server and to the LAN pass; a foreign source and a foreign
    # destination do not.
    to_server = ipv4_packet(CLIENT_IP, SERVER_IP, ident=1)
    to_lan = ipv4_packet(CLIENT_IP, LAN_IP, ident=2)
    for source, destination, ident in [
        ("10.10.10.3", SERVER_IP, 3),
        (CLIENT_IP, "8.8.8.8", 4),
        (CLIENT_IP, SERVER_IP, 1),
        (CLIENT_IP, LAN_IP, 2),
    ]:
        client.send(client_to_server(source, destination, ident))
    wait_until(lambda: len(running.tun.written) == 2, "two packets to reach the TUN device")
    assert running.tun.written == [to_server, to_lan]

    # TUN to client: replies of the server and of the LAN pass; the others do not.
    reply = ipv4_packet(SERVER_IP, CLIENT_IP, ident=5)
    from_lan = ipv4_packet(LAN_IP, CLIENT_IP, ident=6)
    for packet in [
        ipv4_packet("8.8.8.8", CLIENT_IP, ident=7),
        reply,
        ipv4_packet(SERVER_IP, "10.10.10.9", ident=8),
        from_lan,
    ]:
        running.tun.inject(packet)
    assert client.read_frame() == (FrameType.DATA, reply)
    assert client.read_frame() == (FrameType.DATA, from_lan)

    client.send(encode(FrameType.CLOSE, bytes([CloseReason.SHUTDOWN])))
    summary = wait_for_log(caplog, "session of 'client1' ended").getMessage()
    assert "the client ended it: SHUTDOWN" in summary
    assert "to client: 2 packets, 80 bytes" in summary
    assert "from client: 2 packets, 80 bytes" in summary
    assert summary.count("dropped: bad source: 1, bad destination: 1") == 2  # each direction


def test_the_tun_device_is_not_read_while_the_link_is_full_and_is_read_again_when_it_has_room(
    start: Callable[..., Running], connect: Callable[..., Client], monkeypatch: pytest.MonkeyPatch
) -> None:
    room = [False]  # what Link.has_room() says; the real one is tested with link.py
    monkeypatch.setattr(server_module.Link, "has_room", lambda self: room[0])
    running = start()
    client = connect(running.port)
    client.welcome()
    packet = ipv4_packet(SERVER_IP, CLIENT_IP, ident=1)

    cpu = time.process_time()
    running.tun.inject(packet)
    time.sleep(0.5)  # long enough for a server that reads it anyway
    assert list(running.tun.queue) == [packet]  # the kernel keeps it, and drops when it is full
    # A server that kept watching a readable device it must not read would spin: select() returns
    # at once, every time. Asleep, it uses almost no CPU time (about 0.5 s when it spins).
    assert time.process_time() - cpu < 0.25

    room[0] = True
    client.send(encode(FrameType.KEEPALIVE))  # something for the loop to wake up for
    assert client.read_frame() == (FrameType.DATA, packet)


# ---- 3. one client after the other (D05) -----------------------------------------------------


def test_the_same_name_replaces_the_old_session_and_the_old_client_is_told(
    start: Callable[..., Running], connect: Callable[..., Client], caplog: pytest.LogCaptureFixture
) -> None:
    running = start()
    first = connect(running.port)
    first.welcome()
    second = connect(running.port)
    second.welcome()

    first.expect_close(CloseReason.REPLACED)
    assert first.is_closed()
    reply = ipv4_packet(SERVER_IP, CLIENT_IP, ident=1)
    running.tun.inject(reply)
    assert second.read_frame() == (FrameType.DATA, reply)  # the new session is the live one
    wait_for_log(caplog, "replaced by a new connection of 'client1'")


def test_another_name_is_refused_with_busy_and_the_active_session_goes_on(
    start: Callable[..., Running], connect: Callable[..., Client], caplog: pytest.LogCaptureFixture
) -> None:
    running = start()
    first = connect(running.port, "client1")
    first.welcome()
    second = connect(running.port, "client2")

    second.expect_close(CloseReason.BUSY)
    assert second.is_closed()
    refusal = wait_for_log(caplog, "'client2' is refused, the session of 'client1' is active")
    assert refusal.levelno == logging.WARNING
    reply = ipv4_packet(SERVER_IP, CLIENT_IP, ident=1)
    running.tun.inject(reply)
    assert first.read_frame() == (FrameType.DATA, reply)  # nothing happened to the first

    # "Busy" is not forever: when the first one is gone, the second may come in.
    first.send(encode(FrameType.CLOSE, bytes([CloseReason.SHUTDOWN])))
    wait_for_log(caplog, "session of 'client1' ended")
    connect(running.port, "client2").welcome()


def test_a_client_that_vanishes_ends_its_session_and_does_not_block_the_next_one(
    start: Callable[..., Running], connect: Callable[..., Client], caplog: pytest.LogCaptureFixture
) -> None:
    running = start()
    first = connect(running.port, "client1")
    first.welcome()
    first.sock.close()  # no CLOSE frame, no TLS close_notify: like a cable pulled
    wait_for_log(caplog, "session of 'client1' ended: connection lost")
    connect(running.port, "client2").welcome()  # not busy


# ---- 4. packets that waited for nobody -------------------------------------------------------


def test_packets_that_arrive_while_nobody_is_connected_are_thrown_away_not_kept(
    start: Callable[..., Running], connect: Callable[..., Client], caplog: pytest.LogCaptureFixture
) -> None:
    running = start()
    for ident in range(3):
        running.tun.inject(ipv4_packet(LAN_IP, CLIENT_IP, ident))  # valid for the next client
    wait_until(lambda: not running.tun.queue, "the server to read the idle TUN device")

    client = connect(running.port)
    client.welcome()
    marker = ipv4_packet(SERVER_IP, CLIENT_IP, ident=99)
    running.tun.inject(marker)
    assert client.read_frame() == (FrameType.DATA, marker)  # and not one of the old three
    wait_for_log(caplog, "3 packets were thrown away while no client was connected")


def test_packets_queued_when_a_session_is_replaced_do_not_reach_the_new_session(
    start: Callable[..., Running], connect: Callable[..., Client]
) -> None:
    running = start()
    first = connect(running.port)
    first.welcome()
    # Packets for the old client that the server has not read yet. readable=False: only the
    # clean-up at the start of a session can find them.
    for ident in range(3):
        running.tun.inject(ipv4_packet(LAN_IP, CLIENT_IP, ident), readable=False)

    second = connect(running.port)
    second.welcome()
    assert not running.tun.queue  # thrown away before WELCOME was sent
    marker = ipv4_packet(SERVER_IP, CLIENT_IP, ident=99)
    running.tun.inject(marker)
    assert second.read_frame() == (FrameType.DATA, marker)


def test_a_refused_client_does_not_take_the_packets_of_the_active_session(
    start: Callable[..., Running], connect: Callable[..., Client]
) -> None:
    running = start()
    first = connect(running.port, "client1")
    first.welcome()
    waiting = ipv4_packet(SERVER_IP, CLIENT_IP, ident=1)
    running.tun.inject(waiting, readable=False)
    connect(running.port, "client2").expect_close(CloseReason.BUSY)
    assert list(running.tun.queue) == [waiting]  # still there for the one who is connected


# ---- 5. connections that have not logged in --------------------------------------------------


def test_silent_connections_below_the_limit_do_not_stop_a_real_client(
    start: Callable[..., Running],
    connect: Callable[..., Client],
    raw: Callable[[int], socket.socket],
) -> None:
    running = start()
    silent = [raw(running.port) for _ in range(MAX_PENDING - 1)]  # one place is left
    connect(running.port).welcome()
    assert not any(closed_by_server(sock, 0.05) for sock in silent)  # still waiting, no harm


@pytest.fixture
def pending_peaks(monkeypatch: pytest.MonkeyPatch) -> list[int]:
    """The number of pending connections after every accept(), taken inside the server thread."""
    peaks: list[int] = []
    real = Server._accept

    def watched(self: Server) -> None:
        real(self)
        peaks.append(self.pending)

    monkeypatch.setattr(Server, "_accept", watched)
    return peaks


def test_20_silent_connections_do_not_stop_a_real_client_that_comes_after_them(
    start: Callable[..., Running],
    connect: Callable[..., Client],
    raw: Callable[[int], socket.socket],
    caplog: pytest.LogCaptureFixture,
) -> None:
    running = start()  # the default limit of 10 s: the silent ones are all still there
    silent = [raw(running.port) for _ in range(20)]
    began = time.monotonic()
    connect(running.port).welcome()
    assert time.monotonic() - began < 2  # at once, not after the time limit of the silent ones

    # The real client was the 21st. Room was made for 13 connections by closing the oldest
    # ones, the 7 newest are still waiting (the real client has left the pending state).
    assert all(closed_by_server(sock, TIMEOUT) for sock in silent[:13])
    assert not any(closed_by_server(sock, 0.05) for sock in silent[13:])
    # The test logs at DEBUG, like a server with -v, so every line is written. Section 12 has the
    # server without -v, where a flood of them is limited.
    assert len(log_lines(caplog, "closed to make room", logging.WARNING)) == 13


def test_silent_connections_that_keep_arriving_do_not_stop_a_real_client_who_logs_in(
    start: Callable[..., Running],
    connect: Callable[..., Client],
    raw: Callable[[int], socket.socket],
) -> None:
    running = start()
    for _ in range(MAX_PENDING):
        raw(running.port)  # all places are taken

    def flood() -> None:
        for _ in range(40):
            raw(running.port)
            time.sleep(0.002)  # about as fast as the server accepts

    thread = threading.Thread(target=flood)
    thread.start()
    time.sleep(0.01)  # the flood is under way
    began = time.monotonic()
    connect(running.port).welcome()  # the handshake takes a few milliseconds
    assert time.monotonic() - began < 2
    thread.join(TIMEOUT)


def test_the_number_of_pending_connections_never_exceeds_the_limit(
    start: Callable[..., Running],
    connect: Callable[..., Client],
    raw: Callable[[int], socket.socket],
    pending_peaks: list[int],
) -> None:
    running = start()
    for _ in range(30):
        raw(running.port)
    connect(running.port).welcome()  # the 31st; it is accepted after all of the others
    assert max(pending_peaks) == MAX_PENDING  # it got that far, and never further
    assert len(pending_peaks) == 31  # and the check saw every accept


def test_the_oldest_pending_connection_is_closed_first_and_the_newest_stays(
    start: Callable[..., Running], raw: Callable[[int], socket.socket]
) -> None:
    running = start()
    held = [raw(running.port) for _ in range(MAX_PENDING)]
    ninth = raw(running.port)
    assert closed_by_server(held[0], TIMEOUT)
    assert not any(closed_by_server(sock, 0.05) for sock in [*held[1:], ninth])


def test_an_active_session_is_never_evicted_by_a_flood_of_silent_connections(
    start: Callable[..., Running],
    connect: Callable[..., Client],
    raw: Callable[[int], socket.socket],
    caplog: pytest.LogCaptureFixture,
) -> None:
    running = start()
    client = connect(running.port)
    client.welcome()
    for _ in range(3 * MAX_PENDING):
        raw(running.port)
    connect(running.port, "client2").expect_close(CloseReason.BUSY)  # the server has seen them all

    reply = ipv4_packet(SERVER_IP, CLIENT_IP, ident=1)
    running.tun.inject(reply)
    assert client.read_frame() == (FrameType.DATA, reply)  # the session is still the live one
    assert not log_lines(caplog, "session of 'client1' ended", logging.INFO)


@pytest.mark.parametrize(
    "start_of_a_handshake",
    [b"", b"\x16\x03\x01\x02\x00"],  # nothing at all, and the header of a TLS record without it
    ids=["silent", "half-a-record"],
)
def test_a_handshake_that_never_finishes_is_closed_when_the_time_is_up_and_not_before(
    start: Callable[..., Running],
    connect: Callable[..., Client],
    raw: Callable[[int], socket.socket],
    caplog: pytest.LogCaptureFixture,
    start_of_a_handshake: bytes,
) -> None:
    running = start(handshake_timeout=0.5)
    sock = raw(running.port)
    port = sock.getsockname()[1]
    began = time.monotonic()
    if start_of_a_handshake:
        sock.sendall(start_of_a_handshake)

    assert closed_by_server(sock, TIMEOUT)
    assert 0.4 <= time.monotonic() - began < 3  # waited for the limit, did not wait forever
    line = wait_for_log(caplog, "no TLS handshake within 0.5 s").getMessage()
    assert f"127.0.0.1:{port}" in line
    connect(running.port).welcome()


# ---- 6. errors that belong to one connection -------------------------------------------------


def test_a_context_that_cannot_be_built_refuses_one_connection_only_and_the_next_one_works(
    start: Callable[..., Running],
    connect: Callable[..., Client],
    config: ServerConfig,
    caplog: pytest.LogCaptureFixture,
) -> None:
    running = start()
    first = connect(running.port)
    first.welcome()

    away = config.crl.with_name("crls.away")
    config.crl.rename(away)  # D14: the CRL is read again for every connection
    with pytest.raises(OSError):  # closed before the handshake: there is no context to start it
        connect(running.port)
    error = wait_for_log(caplog, "no TLS context")
    assert error.levelno == logging.ERROR
    assert str(config.crl) in error.getMessage()
    assert "No such file" in error.getMessage()
    # The server did not stop and the session that was there is untouched.
    reply = ipv4_packet(SERVER_IP, CLIENT_IP, ident=1)
    running.tun.inject(reply)
    assert first.read_frame() == (FrameType.DATA, reply)

    away.rename(config.crl)
    second = connect(running.port)
    second.welcome()
    first.expect_close(CloseReason.REPLACED)


def test_a_new_context_for_every_connection_means_a_revoked_client_is_refused_at_once(
    start: Callable[..., Running],
    connect: Callable[..., Client],
    pki_copy: Pki,
    caplog: pytest.LogCaptureFixture,
) -> None:
    running = start()
    connect(running.port, "client2").welcome()
    pki_copy.run("revoke.sh", "client2")  # the server is running and is not told
    returning = connect(running.port, "client2")
    assert wait_for_log(caplog, "it has been revoked").levelno == logging.WARNING
    assert returning.is_closed()
    connect(running.port, "client1").expect_close(CloseReason.BUSY)  # the old session is not cut


GARBAGE = [
    pytest.param(b"\xff\x00\x00", "unknown frame type 255", id="unknown-type"),
    pytest.param(bytes([1, 0, 5]) + b"abcde", "DATA frame with 5 payload bytes", id="short-data"),
    pytest.param(bytes([1, 0xFF, 0xFF]), "DATA frame with 65535 payload bytes", id="huge-length"),
    pytest.param(
        encode(FrameType.WELCOME, bytes(12)), "WELCOME frame after login", id="welcome-again"
    ),
]


@pytest.mark.parametrize(("garbage", "reason"), GARBAGE)
def test_garbage_after_login_closes_that_session_with_a_protocol_error_and_nothing_else(
    start: Callable[..., Running],
    connect: Callable[..., Client],
    caplog: pytest.LogCaptureFixture,
    garbage: bytes,
    reason: str,
) -> None:
    running = start()
    client = connect(running.port, "client1")
    client.welcome()
    client.send(garbage)

    client.expect_close(CloseReason.PROTOCOL_ERROR)
    assert client.is_closed()
    wait_for_log(caplog, f"protocol violation: {reason}")
    assert running.tun.written == []
    connect(running.port, "client2").welcome()  # the session ended, so this is not "busy"


def test_connections_that_leave_before_the_login_do_not_fill_the_log(
    start: Callable[..., Running],
    connect: Callable[..., Client],
    raw: Callable[[int], socket.socket],
    caplog: pytest.LogCaptureFixture,
) -> None:
    running = start()
    for _ in range(20):
        raw(running.port).close()  # connects, says nothing, leaves
    connect(running.port).welcome()  # the server has seen all of them by now
    left = [r for r in caplog.records if "during the TLS handshake" in r.getMessage()]
    assert left and all(r.levelno == logging.DEBUG for r in left)  # seen with --verbose only


def test_something_that_is_not_tls_is_closed_and_the_server_goes_on(
    start: Callable[..., Running],
    connect: Callable[..., Client],
    raw: Callable[[int], socket.socket],
) -> None:
    running = start()
    for hello in (b"GET / HTTP/1.1\r\n\r\n", bytes(100), b"\x16\x03\x01\x00\x05hello"):
        sock = raw(running.port)
        sock.sendall(hello)
        assert closed_by_server(sock)
    reset = raw(running.port)  # and one that resets the connection during the handshake
    reset.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack("ii", 1, 0))
    reset.close()
    connect(running.port).welcome()


def test_a_bug_in_the_handling_of_one_connection_is_logged_and_does_not_end_the_server(
    start: Callable[..., Running],
    connect: Callable[..., Client],
    monkeypatch: pytest.MonkeyPatch,
    caplog: pytest.LogCaptureFixture,
) -> None:
    real = server_module.peer_name
    calls: list[int] = []

    def broken(sock: ssl.SSLSocket) -> str:
        calls.append(1)
        if len(calls) == 1:
            raise RuntimeError("a bug")
        return real(sock)

    monkeypatch.setattr(server_module, "peer_name", broken)
    running = start()
    assert connect(running.port).is_closed()
    record = wait_for_log(caplog, "internal error with")
    assert record.levelno == logging.ERROR and record.exc_info is not None
    connect(running.port).welcome()


def test_a_certificate_without_a_usable_name_is_refused_and_the_server_goes_on(
    start: Callable[..., Running],
    connect: Callable[..., Client],
    monkeypatch: pytest.MonkeyPatch,
    caplog: pytest.LogCaptureFixture,
) -> None:
    real = server_module.peer_name
    calls: list[int] = []

    def unusable(sock: ssl.SSLSocket) -> str:
        calls.append(1)
        if len(calls) == 1:
            raise TlsSetupError("the common name 'x' of the peer certificate is not usable")
        return real(sock)

    monkeypatch.setattr(server_module, "peer_name", unusable)
    running = start()
    connect(running.port).expect_close(CloseReason.PROTOCOL_ERROR)
    assert wait_for_log(caplog, "is not usable").levelno == logging.WARNING
    connect(running.port).welcome()


# ---- 7. errors that end the program ----------------------------------------------------------


@pytest.mark.parametrize("operation", ["read", "write"])
def test_an_error_of_the_tun_device_ends_the_server_after_the_client_was_told(
    start: Callable[..., Running], connect: Callable[..., Client], operation: str
) -> None:
    running = start()
    client = connect(running.port)
    client.welcome()
    running.tun.error = TunError("TUN device tun-test is gone")
    if operation == "read":
        running.tun.inject(ipv4_packet(SERVER_IP, CLIENT_IP))
    else:
        client.send(client_to_server())

    running.thread.join(TIMEOUT)
    assert not running.thread.is_alive()
    assert [str(e) for e in running.failure] == ["TUN device tun-test is gone"]
    running.failure.clear()  # it was expected
    client.expect_close(CloseReason.SHUTDOWN)


# ---- 8. shutdown -----------------------------------------------------------------------------


def test_stop_tells_the_client_closes_pending_connections_and_stops_listening(
    start: Callable[..., Running],
    connect: Callable[..., Client],
    raw: Callable[[int], socket.socket],
    caplog: pytest.LogCaptureFixture,
) -> None:
    running = start()
    client = connect(running.port)
    client.welcome()
    pending = raw(running.port)

    # The loop has to be asleep in select() first. Otherwise the new connection would wake it up
    # by chance, and a stop() that does not wake it would go unnoticed.
    time.sleep(0.3)
    running.stop()
    client.expect_close(CloseReason.SHUTDOWN)
    assert client.is_closed()
    assert closed_by_server(pending)
    with pytest.raises(ConnectionRefusedError):
        socket.create_connection(("127.0.0.1", running.port), timeout=TIMEOUT)
    assert "session of 'client1' ended: the server is shutting down" in caplog.text


def test_stop_before_run_makes_run_return_at_once(
    config: ServerConfig, caplog: pytest.LogCaptureFixture
) -> None:
    caplog.set_level(logging.DEBUG, logger="busvpn")
    tun = FakeTun()
    server = Server(config, tun)
    server.stop()  # a signal that came during the start
    server.run()
    assert "server stopped" in caplog.text
    tun.close()


def test_sigterm_ends_serve_with_code_0_after_a_close_frame_and_a_second_signal_is_harmless(
    config: ServerConfig, connect: Callable[..., Client], monkeypatch: pytest.MonkeyPatch
) -> None:
    tun = FakeTun()
    opened: list[tuple[Any, ...]] = []

    def open_tun(*args: Any) -> FakeTun:
        opened.append(args)
        return tun

    monkeypatch.setattr(server_module, "TunDevice", open_tun)
    config = replace(config, port=free_port())
    main = threading.main_thread().ident
    assert main is not None
    outcome: dict[str, object] = {}

    def the_client() -> None:
        try:
            for _ in range(500):  # the server needs a moment to start listening
                try:
                    client = connect(config.port)
                    break
                except ConnectionRefusedError:
                    time.sleep(0.01)
            client.welcome()
            signal.pthread_kill(main, signal.SIGTERM)
            signal.pthread_kill(main, signal.SIGINT)  # the second one
            outcome["frame"] = client.read_frame()
            outcome["closed"] = client.is_closed()
        except BaseException as exc:
            outcome["error"] = exc

    def too_slow(number: int, frame: object) -> None:
        raise AssertionError("serve() did not return")

    # If serve() does not react to the signals, SIGALRM makes the test fail instead of hang. Its
    # handler is the test's own, so a broken handler of serve() cannot swallow it.
    signal.signal(signal.SIGALRM, too_slow)
    signal.alarm(15)
    thread = threading.Thread(target=the_client)
    thread.start()
    code = serve(config)
    signal.alarm(0)
    thread.join(TIMEOUT)

    assert outcome == {"frame": (FrameType.CLOSE, bytes([CloseReason.SHUTDOWN])), "closed": True}
    assert code == 0
    assert opened == [("tun-test", IPv4Interface("10.10.10.1/24"), MTU)]
    assert tun.closed  # nothing is left


# ---- 9. start --------------------------------------------------------------------------------


def test_a_wrong_tls_file_stops_the_start_before_any_device_is_opened(
    config: ServerConfig, monkeypatch: pytest.MonkeyPatch
) -> None:
    opened: list[object] = []
    monkeypatch.setattr(server_module, "TunDevice", lambda *args: opened.append(args))
    config.crl.unlink()
    with pytest.raises(TlsSetupError) as info:
        serve(config)
    assert str(config.crl) in str(info.value)
    assert opened == []


def test_an_interrupt_during_the_start_ends_serve_with_code_0(
    config: ServerConfig, monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
    def interrupted(*args: object) -> None:
        raise KeyboardInterrupt  # what SIGINT and, before the loop runs, SIGTERM do

    caplog.set_level(logging.INFO, logger="busvpn")
    monkeypatch.setattr(server_module, "TunDevice", interrupted)
    assert serve(config) == 0
    assert "stopped during the start" in caplog.text
    assert signal.getsignal(signal.SIGTERM) is signal.default_int_handler


def test_a_device_that_cannot_be_opened_is_an_error_not_a_hang(
    config: ServerConfig, monkeypatch: pytest.MonkeyPatch
) -> None:
    def refused(*args: object) -> None:
        raise TunError("cannot create TUN device 'tun-test': permission denied")

    monkeypatch.setattr(server_module, "TunDevice", refused)
    with pytest.raises(TunError, match="permission denied"):
        serve(config)


def test_an_address_in_use_is_reported_with_the_address(config: ServerConfig) -> None:
    with socket.socket() as occupied:
        occupied.bind(("127.0.0.1", 0))
        occupied.listen()
        port = occupied.getsockname()[1]
        tun = FakeTun()
        with pytest.raises(OSError, match=f"cannot listen on 127.0.0.1:{port}.*in use"):
            Server(replace(config, port=port), tun)
        tun.close()


def test_the_listening_address_can_be_used_again_at_once_after_a_stop(
    start: Callable[..., Running], connect: Callable[..., Client], config: ServerConfig
) -> None:
    # A connection that was open at the stop leaves TIME_WAIT behind. Without SO_REUSEADDR the
    # next start would fail with "address in use" (after kill -9, too).
    first = start()
    port = first.port
    connect(port).welcome()
    first.stop()
    tun = FakeTun()
    again = Server(replace(config, port=port), tun)
    assert again.port == port
    again.stop()
    again.run()
    tun.close()


# ---- 10. keepalive and dead peer detection ----------------------------------------------------

# The real times are 5 s and 15 s. The tests use a twentieth of them. The loop reads the two
# constants of busvpn.session at the moment of each decision, so patching them is enough.
INTERVAL, DEAD = 0.2, 0.6


@pytest.fixture
def short_heartbeat(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(session_module, "KEEPALIVE_INTERVAL", INTERVAL)
    monkeypatch.setattr(session_module, "DEAD_AFTER", DEAD)


def talk_and_listen(client: Client, seconds: float, keepalives: bool) -> list[Frame]:
    """For `seconds`: read what the server sends and, if asked, send a KEEPALIVE per INTERVAL."""
    client.sock.settimeout(0.02)
    decoder, frames = FrameDecoder(), []
    end = time.monotonic() + seconds
    next_keepalive = time.monotonic()
    while time.monotonic() < end:
        if keepalives and time.monotonic() >= next_keepalive:
            client.send(encode(FrameType.KEEPALIVE))
            next_keepalive += INTERVAL
        try:
            frames += decoder.feed(client.sock.recv(4096))
        except TimeoutError:
            pass
    client.sock.settimeout(TIMEOUT)
    return frames


def count_log(caplog: pytest.LogCaptureFixture, text: str) -> int:
    return sum(text in record.getMessage() for record in caplog.records)


def read_until_closed(client: Client, seconds: float = TIMEOUT) -> tuple[list[Frame], float]:
    """Everything the server sends until it ends the connection, and how long that took. The
    server keeps sending keepalives, so the end of the data is not enough to stop waiting: the
    whole wait has a limit."""
    decoder, frames, started = FrameDecoder(), [], time.monotonic()
    while time.monotonic() - started < seconds:
        client.sock.settimeout(seconds)
        try:
            chunk = client.sock.recv(4096)
        except (ssl.SSLError, ConnectionError):  # an end without close_notify
            chunk = b""
        if not chunk:
            return frames, time.monotonic() - started
        frames += decoder.feed(chunk)
    pytest.fail(f"the server did not end the connection within {seconds:g} s")


def read_data(client: Client, seconds: float = TIMEOUT) -> bytes:
    """The next DATA payload; the KEEPALIVE frames in front of it are skipped."""
    end = time.monotonic() + seconds
    while time.monotonic() < end:
        kind, payload = client.read_frame()
        if kind is FrameType.DATA:
            return payload
    pytest.fail(f"no DATA frame within {seconds:g} s")


def test_the_server_sends_a_keepalive_every_interval_and_keeps_a_client_that_does_the_same(
    short_heartbeat: None,
    start: Callable[..., Running],
    connect: Callable[..., Client],
    caplog: pytest.LogCaptureFixture,
) -> None:
    running = start()
    client = connect(running.port)
    client.welcome()
    frames = talk_and_listen(client, 2.5 * DEAD, keepalives=True)  # 1.5 s: 2.5 dead times
    # One keepalive per INTERVAL is 7 or 8 in 1.5 s; the limits allow for a late one. And nothing
    # else is sent: the keepalive is not a reply to ours.
    assert {kind for kind, _ in frames} == {FrameType.KEEPALIVE}
    assert 5 <= len(frames) <= 9
    packet = ipv4_packet(LAN_IP, CLIENT_IP, ident=7)
    running.tun.inject(packet)
    assert read_data(client) == packet  # the session is alive after 2.5 dead times
    assert log_lines(caplog, "session of", logging.INFO) == []


def test_a_client_that_goes_silent_loses_its_session_after_the_dead_time_and_the_place_is_free(
    short_heartbeat: None,
    start: Callable[..., Running],
    connect: Callable[..., Client],
    caplog: pytest.LogCaptureFixture,
) -> None:
    running = start()
    first = connect(running.port, "client1")
    first.welcome()
    frames, waited = read_until_closed(first)  # sends nothing: the connection stays open
    assert DEAD - 0.1 <= waited <= DEAD + 1.0  # not at once, and not much later
    # The server said it was alive until the end, and gave no reason: none of the four reasons
    # of CLOSE is "silence", and a peer that does not answer cannot read one.
    assert {kind for kind, _ in frames} == {FrameType.KEEPALIVE}
    wait_for_log(caplog, "session of 'client1' ended")  # the server logs after it has closed
    ended = log_lines(caplog, "session of 'client1' ended", logging.INFO)
    assert len(ended) == 1
    assert "connection lost: nothing has arrived from the client for" in ended[0]
    assert "to client: 0 packets, 0 bytes, dropped: none" in ended[0]  # the counters are logged
    assert re.search(r"; lasted \d+ s$", ended[0]), ended[0]
    # Only that session ended, and the place is free: another name is not told "busy".
    second = connect(running.port, "client2")
    assert second.welcome().address.ip == IPv4Address(CLIENT_IP)
    assert log_lines(caplog, "busy", logging.WARNING) == []


def test_a_client_that_sends_data_now_and_then_is_never_dead(
    short_heartbeat: None, start: Callable[..., Running], connect: Callable[..., Client]
) -> None:
    # A DATA frame is a sign of life like a KEEPALIVE. One every 0.4 s is far below DEAD.
    running = start()
    client = connect(running.port)
    client.welcome()
    for ident in range(4):
        client.send(client_to_server(ident=ident))
        talk_and_listen(client, 2 * INTERVAL, keepalives=False)
    running.tun.inject(ipv4_packet(LAN_IP, CLIENT_IP, ident=9))
    assert read_data(client) == ipv4_packet(LAN_IP, CLIENT_IP, ident=9)


def test_a_server_that_sends_data_needs_no_keepalive(
    short_heartbeat: None, start: Callable[..., Running], connect: Callable[..., Client]
) -> None:
    # A DATA frame says "I am alive" as well as a KEEPALIVE does. A packet every 0.1 s is faster
    # than the interval of 0.2 s, so the server has no reason to add a frame of its own.
    running = start()
    client = connect(running.port)
    client.welcome()
    frames: list[Frame] = []
    for ident in range(10):
        running.tun.inject(ipv4_packet(LAN_IP, CLIENT_IP, ident=ident))
        frames += talk_and_listen(client, 0.1, keepalives=True)
    kinds = [kind for kind, _ in frames]
    assert kinds.count(FrameType.DATA) == 10
    # A keepalive that falls between the login and the first packet is allowed. Without the
    # rule there would be one every 0.2 s: five or more.
    assert kinds.count(FrameType.KEEPALIVE) <= 1


class FrozenServer:
    """The loop of the server is stopped between two steps, while its client goes on."""

    def __init__(self, monkeypatch: pytest.MonkeyPatch) -> None:
        self.freezer = Freezer(monkeypatch, server_module.Server, server_module)


@pytest.fixture
def frozen(monkeypatch: pytest.MonkeyPatch) -> FrozenServer:
    return FrozenServer(monkeypatch)


def test_a_server_that_was_frozen_for_a_minute_reads_the_waiting_keepalives_before_it_judges(
    short_heartbeat: None,
    frozen: FrozenServer,
    start: Callable[..., Running],
    connect: Callable[..., Client],
    caplog: pytest.LogCaptureFixture,
) -> None:
    # The server is stopped (SIGSTOP). Its client goes on, and the keepalives wait in the socket.
    # When the server continues, its clock says that 60 s have passed since the last frame.
    running = start()
    client = connect(running.port)
    client.welcome()
    frozen.freezer.freeze()
    for _ in range(3):
        client.send(encode(FrameType.KEEPALIVE))
    time.sleep(0.1)
    frozen.freezer.thaw(away=60.0)
    packet = ipv4_packet(LAN_IP, CLIENT_IP, ident=5)
    running.tun.inject(packet)
    assert read_data(client) == packet  # the session lives
    assert log_lines(caplog, "session of", logging.INFO) == []


def test_a_server_that_was_frozen_and_finds_nothing_waiting_ends_the_session(
    short_heartbeat: None,
    frozen: FrozenServer,
    start: Callable[..., Running],
    connect: Callable[..., Client],
    caplog: pytest.LogCaptureFixture,
) -> None:
    # The same freeze, but the client has said nothing: the control for the test above. Without
    # it that test would pass for a server that never ends a session at all.
    running = start()
    client = connect(running.port)
    client.welcome()
    frozen.freezer.freeze()
    time.sleep(0.1)
    frozen.freezer.thaw(away=60.0)
    read_until_closed(client)
    wait_for_log(caplog, "session of 'client1' ended")  # the server logs after it has closed
    ended = log_lines(caplog, "session of 'client1' ended", logging.INFO)
    assert len(ended) == 1
    assert re.search(r"nothing has arrived from the client for 6\d s", ended[0])
    # The session started before the freeze: the minute that the clock jumped is in its duration.
    assert re.search(r"; lasted 1 min 0\d s$", ended[0]), ended[0]


def test_the_server_sleeps_until_the_nearest_of_the_keepalive_and_a_handshake_deadline(
    monkeypatch: pytest.MonkeyPatch,
    start: Callable[..., Running],
    connect: Callable[..., Client],
    raw: Callable[[int], socket.socket],
    caplog: pytest.LogCaptureFixture,
) -> None:
    # The keepalive is 1 s away, a handshake deadline 0.3 s. select() must wake up for the
    # deadline, and then still for the keepalive, and in between it must not spin.
    monkeypatch.setattr(session_module, "KEEPALIVE_INTERVAL", 1.0)
    monkeypatch.setattr(session_module, "DEAD_AFTER", 3.0)
    running = start(handshake_timeout=0.3)
    timeouts: list[float | None] = []
    real_select = running.server._selector.select

    def spy(timeout: float | None = None) -> Any:
        timeouts.append(timeout)
        return real_select(timeout)

    running.server._selector.select = spy  # type: ignore[method-assign]
    client = connect(running.port)
    client.welcome()
    logged_in = time.monotonic()
    timeouts.clear()  # what the loop did before the session existed is not the question
    raw(running.port)  # a connection that never starts its handshake
    wait_for_log(caplog, "no TLS handshake within 0.3 s")
    assert time.monotonic() - logged_in <= 0.3 + 0.25  # on time, although the keepalive is later
    assert client.read_frame() == (FrameType.KEEPALIVE, b"")
    assert 0.8 <= time.monotonic() - logged_in <= 1.5  # and the keepalive came on time too
    assert None not in timeouts  # it never sleeps for ever while a session is waiting
    assert max(t for t in timeouts if t is not None) <= 1.0
    assert len(timeouts) < 30, f"{len(timeouts)} calls of select(): a busy loop"


def test_a_peer_that_sends_keepalives_but_never_reads_keeps_its_session_and_gets_no_more_output(
    short_heartbeat: None,
    pki_copy: Pki,
    start: Callable[..., Running],
    caplog: pytest.LogCaptureFixture,
) -> None:
    running = start()
    # Small buffers on both sides, so that the socket really is full: the accepted socket
    # inherits the size from the listening one.
    running.server._listener.setsockopt(socket.SOL_SOCKET, socket.SO_SNDBUF, 16384)
    plain = socket.socket()
    plain.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 4096)
    plain.connect(("127.0.0.1", running.port))
    ctx = client_context(pki_copy.ca, *pki_copy.client("client1"))
    client = Client(ctx.wrap_socket(plain, server_hostname=SERVER_NAME))
    try:
        # From here on this client sends and never reads. The LAN sends it a flood.
        wait_for_log(caplog, "session started")
        for ident in range(600):
            running.tun.inject(full_size_packet(LAN_IP, CLIENT_IP, ident))
        active = running.server._active
        assert active is not None
        wait_until(lambda: active.link.queued >= OUTPUT_LIMIT, "the output buffer to fill up")
        queued_keepalives = count_log(caplog, "queueing a KEEPALIVE")
        end = time.monotonic() + 3 * DEAD
        while time.monotonic() < end:  # the client is alive and says so, and reads nothing
            client.send(encode(FrameType.KEEPALIVE))
            time.sleep(INTERVAL)
            assert active.link.queued <= OUTPUT_LIMIT + 1403  # the bound of link.py holds
        assert running.server._active is active  # the session stays: the peer is not silent
        assert log_lines(caplog, "session of", logging.INFO) == []
        # Every INTERVAL a keepalive was due, and none was queued: the buffer is not empty.
        assert count_log(caplog, "queueing a KEEPALIVE") == queued_keepalives
    finally:
        client.sock.close()


# ---- 11. which connection is closed to make room ---------------------------------------------
# Every connection of these tests comes from the machine itself. Linux accepts any address of
# 127.0.0.0/8 as the source, so a test can be several "computers" by binding to 127.0.0.2, .3 ...


@pytest.fixture
def raw_from(start: Callable[..., Running]) -> Iterator[Callable[[int, str], socket.socket]]:
    """raw_from(port, "127.0.0.2") -> a plain TCP connection that comes from that address."""
    sockets: list[socket.socket] = []

    def make(port: int, source: str) -> socket.socket:
        sock = socket.socket()
        sock.settimeout(TIMEOUT)
        sock.bind((source, 0))
        sock.connect(("127.0.0.1", port))
        sockets.append(sock)
        return sock

    yield make
    for sock in sockets:
        sock.close()


def log_in_over(sock: socket.socket, pki_copy: Pki) -> Client:
    """The TLS handshake of client1 over a connection that was opened earlier."""
    context = client_context(pki_copy.ca, *pki_copy.client("client1"))
    return Client(context.wrap_socket(sock, server_hostname=SERVER_NAME))


def test_a_real_client_with_a_slow_handshake_survives_a_flood_from_another_address(
    start: Callable[..., Running],
    raw_from: Callable[[int, str], socket.socket],
    pki_copy: Pki,
) -> None:
    running = start()
    # Connected and not yet heard from, as over a line with a round trip of 80 ms: the oldest
    # connection of all. Under the rule "the oldest goes" this is the one that is closed first.
    slow = raw_from(running.port, "127.0.0.2")
    flood = [raw_from(running.port, "127.0.0.1") for _ in range(3 * MAX_PENDING)]
    # The server has dealt with nearly all of them when this one is closed: every one of the
    # flood needed a place. Only now does the slow client say its first word.
    assert closed_by_server(flood[-MAX_PENDING - 1], TIMEOUT)

    client = log_in_over(slow, pki_copy)
    try:
        client.welcome()
    finally:
        client.sock.close()


def test_a_flood_from_the_address_of_the_real_client_still_pushes_it_out(
    start: Callable[..., Running],
    raw_from: Callable[[int, str], socket.socket],
    pki_copy: Pki,
) -> None:
    # The limit of the rule, and the control of the test above: without it that test would pass
    # also if the flood were too weak to push anybody out. Behind one NAT address the real client
    # and the attacker are the same "address", and the real client is the oldest.
    running = start()
    slow = raw_from(running.port, "127.0.0.1")
    flood = [raw_from(running.port, "127.0.0.1") for _ in range(3 * MAX_PENDING)]
    assert closed_by_server(flood[-MAX_PENDING - 1], TIMEOUT)  # as in the test above
    with pytest.raises(OSError):  # the server has closed it
        log_in_over(slow, pki_copy)


def test_with_the_same_number_at_several_addresses_the_oldest_connection_of_those_goes(
    start: Callable[..., Running], raw_from: Callable[[int, str], socket.socket]
) -> None:
    running = start()
    # In the order of arrival. The addresses .1 and .2 hold three each and .3 holds two, but
    # the oldest connection of all is one of .3, which does not hold the most.
    order = ["127.0.0.3", "127.0.0.1", "127.0.0.2", "127.0.0.1", "127.0.0.2", "127.0.0.3"]
    order += ["127.0.0.1", "127.0.0.2"]
    held = [raw_from(running.port, address) for address in order]
    raw_from(running.port, "127.0.0.4")  # a place is needed
    assert closed_by_server(held[1], TIMEOUT)  # the oldest of .1 and .2
    assert not any(closed_by_server(sock, 0.05) for sock in [held[0], *held[2:]])


def test_when_every_address_holds_one_connection_the_oldest_of_all_goes(
    start: Callable[..., Running], raw_from: Callable[[int, str], socket.socket]
) -> None:
    running = start()
    held = [raw_from(running.port, f"127.0.0.{n}") for n in range(1, MAX_PENDING + 1)]
    raw_from(running.port, "127.0.0.9")
    assert closed_by_server(held[0], TIMEOUT)
    assert not any(closed_by_server(sock, 0.05) for sock in held[1:])


def test_the_port_does_not_make_an_address(
    start: Callable[..., Running], raw_from: Callable[[int, str], socket.socket]
) -> None:
    # Eight connections of one address have eight different ports, and the ninth address is
    # another one: if the port counted, every connection would be an address of its own, all
    # would hold one, and the oldest of all (the one of .2) would go.
    running = start()
    older = raw_from(running.port, "127.0.0.2")
    crowd = [raw_from(running.port, "127.0.0.1") for _ in range(MAX_PENDING - 1)]
    assert len({sock.getsockname()[1] for sock in crowd}) == MAX_PENDING - 1
    raw_from(running.port, "127.0.0.3")
    assert closed_by_server(crowd[0], TIMEOUT)
    assert not closed_by_server(older, 0.05)


# ---- 12. the log under a flood ---------------------------------------------------------------
# The server writes a line for every connection that is refused or closed before the login, and
# a program on the network can make hundreds of them per second. The limit is 10 lines per 5 s
# (linebudget.py); these tests use 2 lines per second, so that they are short. The limit is for a
# server without -v: the tests at DEBUG, like all of the file above, write every line.

SMALL_LIMIT, SMALL_WINDOW = 2, 1.0


@pytest.fixture
def small_budget(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(server_module, "LOG_LIMIT", SMALL_LIMIT)
    monkeypatch.setattr(server_module, "LOG_WINDOW", SMALL_WINDOW)


@pytest.fixture
def without_v(start: Callable[..., Running], caplog: pytest.LogCaptureFixture) -> None:
    """The log of a server that is not started with -v: INFO and above."""
    caplog.set_level(logging.INFO, logger="busvpn")


def no_certificate(pki_copy: Pki) -> ssl.SSLContext:
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    context.load_verify_locations(pki_copy.ca)
    return context


def stranger_lines(caplog: pytest.LogCaptureFixture) -> list[str]:
    """What the server wrote about connections that had not logged in."""
    messages = [r.getMessage() for r in caplog.records if r.name == "busvpn.server"]
    return [
        m
        for m in messages
        if m.startswith(("connection from", "refused the connection", "internal error"))
    ]


def reported_as_left_out(caplog: pytest.LogCaptureFixture) -> list[int]:
    """The numbers in the lines that say how many lines were left out."""
    found = [re.match(r"(\d+) more log lines", r.getMessage()) for r in caplog.records]
    return [int(m.group(1)) for m in found if m]


def assert_limited(caplog: pytest.LogCaptureFixture, lines_made: int) -> None:
    """The flood made `lines_made` lines. A few were written, and the others were counted. The
    count is written without another connection to wake the server up: the test does not make
    one."""
    deadline = time.monotonic() + TIMEOUT
    while time.monotonic() < deadline:
        written, left_out = len(stranger_lines(caplog)), sum(reported_as_left_out(caplog))
        if written + left_out >= lines_made:
            break
        time.sleep(0.01)
    assert written + left_out == lines_made, f"{written} written, {left_out} counted"
    assert 1 <= written <= lines_made // 2  # a few lines, not all of them
    assert left_out >= 1


def test_a_handful_of_refusals_one_after_the_other_are_all_written_in_full(
    start: Callable[..., Running],
    connect: Callable[..., Client],
    pki_copy: Pki,
    without_v: None,
    caplog: pytest.LogCaptureFixture,
) -> None:
    running = start()  # the real limit, 10 lines per 5 s
    asked = [
        ("revoked", "it has been revoked"),
        ("expired", "it has expired"),
        ("wrong-eku", "not meant for this use"),
        ("no certificate", "the peer sent none"),
    ]
    ports = []
    for label, _ in asked:
        context = no_certificate(pki_copy) if label == "no certificate" else None
        context = context or client_context(pki_copy.ca, *pki_copy.bad(label))
        ports.append(connect(running.port, context=context).sock.getsockname()[1])
    wait_until(lambda: len(stranger_lines(caplog)) == len(asked), "four lines about four refusals")
    for line, port, (_, sentence) in zip(stranger_lines(caplog), ports, asked, strict=True):
        assert f"127.0.0.1:{port}" in line and sentence in line  # the address and the reason
    assert running.server._budget.report_due() is None  # nothing was left out


def test_a_flood_of_refused_certificates_writes_a_few_lines_and_then_the_count(
    small_budget: None,
    without_v: None,
    start: Callable[..., Running],
    connect: Callable[..., Client],
    pki_copy: Pki,
    caplog: pytest.LogCaptureFixture,
) -> None:
    running = start()
    for _ in range(12):
        connect(running.port, context=no_certificate(pki_copy))
    assert_limited(caplog, lines_made=12)  # the flood is over; the count comes by itself
    warning = next(r for r in caplog.records if "left out" in r.getMessage())
    assert warning.levelno == logging.WARNING


def test_with_v_every_line_is_written_and_nothing_is_left_out(
    small_budget: None,
    start: Callable[..., Running],  # the log of `start` is at DEBUG, like -v
    connect: Callable[..., Client],
    pki_copy: Pki,
    caplog: pytest.LogCaptureFixture,
) -> None:
    running = start()
    for _ in range(12):
        connect(running.port, context=no_certificate(pki_copy))
    wait_until(lambda: len(stranger_lines(caplog)) == 12, "12 lines about 12 refusals")
    time.sleep(2 * SMALL_WINDOW)
    assert reported_as_left_out(caplog) == []


def test_lines_that_are_not_written_anyway_do_not_use_up_the_limit(
    small_budget: None,
    without_v: None,
    start: Callable[..., Running],
    connect: Callable[..., Client],
    raw: Callable[[int], socket.socket],
    pki_copy: Pki,
    caplog: pytest.LogCaptureFixture,
) -> None:
    running = start()
    for _ in range(6 * SMALL_LIMIT):
        raw(running.port).close()  # leaves before the login: a line for -v only
    connect(running.port).welcome()  # the server has seen all of them when this one is in
    for _ in range(SMALL_LIMIT):
        connect(running.port, context=no_certificate(pki_copy))
    wait_until(lambda: len(stranger_lines(caplog)) == SMALL_LIMIT, "the refusals to be written")
    assert running.server._budget.report_due() is None  # nothing was left out


def test_a_flood_of_logins_that_are_busy_is_limited(
    small_budget: None,
    without_v: None,
    start: Callable[..., Running],
    connect: Callable[..., Client],
    caplog: pytest.LogCaptureFixture,
) -> None:
    running = start()
    connect(running.port, "client1").welcome()  # the place is taken
    for _ in range(12):
        connect(running.port, "client2")
    assert_limited(caplog, lines_made=12)


def test_a_flood_of_silent_connections_that_run_out_of_time_is_limited(
    small_budget: None,
    without_v: None,
    start: Callable[..., Running],
    raw: Callable[[int], socket.socket],
    caplog: pytest.LogCaptureFixture,
) -> None:
    running = start(handshake_timeout=0.3)
    for _ in range(MAX_PENDING):  # no more than the places: nothing is pushed out
        raw(running.port)
    assert_limited(caplog, lines_made=MAX_PENDING)
    assert any("no TLS handshake within 0.3 s" in line for line in stranger_lines(caplog))


def test_a_flood_of_silent_connections_that_push_each_other_out_is_limited(
    small_budget: None,
    without_v: None,
    start: Callable[..., Running],
    raw: Callable[[int], socket.socket],
    caplog: pytest.LogCaptureFixture,
) -> None:
    running = start()
    for _ in range(MAX_PENDING + 12):  # the first 8 fit, each of the others pushes one out
        raw(running.port)
    assert_limited(caplog, lines_made=12)
    assert all("to make room" in line for line in stranger_lines(caplog))


def test_a_flood_of_connections_without_a_tls_context_is_limited(
    small_budget: None,
    without_v: None,
    start: Callable[..., Running],
    raw: Callable[[int], socket.socket],
    config: ServerConfig,
    caplog: pytest.LogCaptureFixture,
) -> None:
    running = start()
    config.crl.rename(config.crl.with_name("crls.away"))  # no CRL: no context (D14)
    for _ in range(12):
        raw(running.port)
    assert_limited(caplog, lines_made=12)
    assert all("no TLS context" in line for line in stranger_lines(caplog))


def test_a_flood_of_internal_errors_is_limited_in_the_same_way(
    small_budget: None,
    without_v: None,
    start: Callable[..., Running],
    connect: Callable[..., Client],
    monkeypatch: pytest.MonkeyPatch,
    caplog: pytest.LogCaptureFixture,
) -> None:
    def broken(sock: ssl.SSLSocket) -> str:
        raise RuntimeError("a bug")

    monkeypatch.setattr(server_module, "peer_name", broken)
    running = start()
    for _ in range(12):
        connect(running.port)
    # Every connection makes two lines: the error with its traceback, and the end of it.
    assert_limited(caplog, lines_made=2 * 12)


def test_a_server_that_stops_in_the_middle_of_a_flood_writes_the_count_first(
    without_v: None,
    start: Callable[..., Running],
    connect: Callable[..., Client],
    pki_copy: Pki,
    monkeypatch: pytest.MonkeyPatch,
    caplog: pytest.LogCaptureFixture,
) -> None:
    monkeypatch.setattr(server_module, "LOG_LIMIT", SMALL_LIMIT)
    monkeypatch.setattr(server_module, "LOG_WINDOW", 60.0)  # it does not end by itself
    running = start()
    for _ in range(12):
        connect(running.port, context=no_certificate(pki_copy))
    wait_until(lambda: running.server._budget.report_due() is not None, "lines to be left out")
    assert reported_as_left_out(caplog) == []  # the window is still open
    running.stop()
    assert sum(reported_as_left_out(caplog)) + len(stranger_lines(caplog)) == 12
    messages = [r.getMessage() for r in caplog.records]
    assert messages.index("server stopped") > max(
        i for i, m in enumerate(messages) if "more log lines" in m
    )  # the count is not the last word


def test_a_session_that_starts_and_ends_in_the_middle_of_a_flood_is_written_in_full(
    without_v: None,
    start: Callable[..., Running],
    connect: Callable[..., Client],
    pki_copy: Pki,
    caplog: pytest.LogCaptureFixture,
) -> None:
    running = start()  # the real limit: 10 lines per 5 s, which the flood uses up at once

    def refuse(count: int) -> None:
        for _ in range(count):
            connect(running.port, context=no_certificate(pki_copy))

    refuse(30)
    wait_until(lambda: running.server._budget.report_due() is not None, "lines to be left out")
    client = connect(running.port, "client1")
    client.welcome()
    refuse(30)  # more of it while the session is up
    client.send(encode(FrameType.CLOSE, bytes([CloseReason.SHUTDOWN])))
    wait_for_log(caplog, "session of 'client1' ended")
    refuse(30)

    assert len(log_lines(caplog, "session started: 'client1'", logging.INFO)) == 1
    assert len(log_lines(caplog, "session of 'client1' ended", logging.INFO)) == 1
    assert len(stranger_lines(caplog)) <= 10  # the flood itself was limited all the time


# ---- 13. arbitrary input after the login (T17b) ----------------------------------------------
# R6, D02, D03, D29: "everything received from the network is untrusted, also after
# authentication". Section 6 has examples. Here client1 logs in at the real Server and then sends
# anything at all, one TLS record of it (hostile_stream.py). hostile_stream.reference() says what a
# program that follows the rules does with those bytes; the examples are compared with it.
#
# Each example has a server of its own, so that nothing of one example is left for the next. The
# fixtures of the test (the configuration, the PKI, the log) are only read by the examples, which
# is why the health check about function-scoped fixtures is switched off. deadline=None because an
# example takes two logins and a few threads, and the time depends on the machine; the waits in it
# have their own limits.

TO_SERVER = hostile_stream.TO_SERVER
SENTINEL = ipv4_packet(CLIENT_IP, SERVER_IP, ident=0xBEEF)  # always passes: the last packet sent
EVERY_KIND = hostile_stream.every_kind(CLIENT_IP, SERVER_IP)  # fixed examples, see hostile_stream
HOSTILE_EXAMPLES = settings(
    max_examples=100, deadline=None, suppress_health_check=[HealthCheck.function_scoped_fixture]
)


@contextlib.contextmanager
def serving(config: ServerConfig) -> Iterator[Running]:
    """A Server in a thread for the length of one example. The loop must not have raised."""
    tun = FakeTun()
    server = Server(config, tun)
    failure: list[BaseException] = []

    def run() -> None:
        try:
            server.run()
        except BaseException as exc:  # shown by the assertion below
            failure.append(exc)

    running = Running(server, tun, threading.Thread(target=run, daemon=True), failure)
    running.thread.start()
    try:
        yield running
    finally:
        running.stop()
        tun.close()
    assert failure == [], "run() raised"


def log_in_as(name: str, port: int, pki: Pki) -> Client:
    plain = socket.create_connection(("127.0.0.1", port), timeout=TIMEOUT)
    try:
        context = client_context(pki.ca, *pki.client(name))
        client = Client(context.wrap_socket(plain, server_hostname=SERVER_NAME))
        client.welcome()
        return client
    except BaseException:
        plain.close()
        raise


def logged_since(caplog: pytest.LogCaptureFixture, mark: int, text: str) -> bool:
    return any(text in r.getMessage() for r in caplog.records[mark:])


def read_the_end(client: Client, tun: FakeTun) -> list[Frame]:
    """What the server sends until it ends the connection. The stream always ends with SENTINEL,
    which the server writes to the device if it reads it as a frame. When that has happened the
    server did not end the session where it had to, and the wait is over at once and not after
    TIMEOUT: that keeps a failing example, and every step that hypothesis then takes to shrink
    it, short."""
    decoder, frames, end = FrameDecoder(), [], time.monotonic() + TIMEOUT
    client.sock.settimeout(0.05)
    while time.monotonic() < end:
        assert SENTINEL not in tun.written, (
            "the server did not end the session where the stream ends it: the last packet of "
            "the stream reached the device"
        )
        try:
            chunk = client.sock.recv(4096)
        except TimeoutError:
            continue
        except (ssl.SSLError, ConnectionError):  # an end without close_notify
            return frames
        if not chunk:
            return frames
        frames += decoder.feed(chunk)
    pytest.fail(f"the server did not end the connection within {TIMEOUT:g} s")


def serve_hostile_input(
    config: ServerConfig,
    pki: Pki,
    caplog: pytest.LogCaptureFixture,
    seen: hostile_stream.Seen,
    stream: bytes,
) -> None:
    """One example: client1 logs in and sends `stream` and then one good packet. Afterwards the
    session is over in the way that the reference says, nothing wrong reached the TUN device, the
    loop is alive and client2 logs in and sends a packet that reaches the device."""
    stream += hostile_stream.data_frame(SENTINEL)
    want = hostile_stream.reference(stream, TO_SERVER)
    mark = len(caplog.records)
    with serving(config) as running:
        tun = running.tun
        client = log_in_as("client1", running.port, pki)
        try:
            client.send(stream)
            if want.kind == "open":
                if want.complete:  # the good packet at the end is read as a frame: it arrives
                    wait_until(lambda: len(tun.written) >= len(want.written), "every packet")
                    assert not logged_since(caplog, mark, "session of 'client1' ended"), (
                        "the session ended, but nothing in the stream may end it"
                    )
                frames: list[Frame] = []
            else:
                frames = read_the_end(client, tun)
        finally:
            client.sock.close()  # for an open session this is the end
        wait_until(lambda: logged_since(caplog, mark, "session of 'client1' ended"), "the end")

        # What the server told the peer, and what it logged as the reason.
        if want.kind == "violation":
            assert frames == [(FrameType.CLOSE, bytes([CloseReason.PROTOCOL_ERROR]))]
            assert logged_since(caplog, mark, "protocol violation")
        elif want.kind == "close":
            assert want.reason is not None
            assert frames == [], "a peer that says goodbye gets nothing back"
            assert logged_since(caplog, mark, f"the client ended it: {want.reason.name}")
        # What reached the TUN device: only packets that the rules allow, in order, and all of
        # them unless the stream was refused as a whole.
        written = list(tun.written)
        hostile_stream.assert_sound(TO_SERVER, written)
        if want.violation == "framing":  # the decoder discards the frames of that read
            assert written == []
        else:  # for a WELCOME the frames in front of it were handled
            assert written == want.written
        assert [r for r in caplog.records[mark:] if r.levelno >= logging.ERROR] == [], (
            "the server logged an error, for example an internal error of one connection"
        )

        # The place is free, the loop works: another client logs in and a packet of it passes.
        second = log_in_as("client2", running.port, pki)
        try:
            ping = ipv4_packet(CLIENT_IP, LAN_IP, ident=0xCAFE)
            second.send(encode(FrameType.DATA, ping))
            wait_until(lambda: ping in tun.written, "the packet of the second client")
        finally:
            second.sock.close()
        assert running.thread.is_alive()
    seen.record(want, written)


def test_frames_of_any_kind_after_the_login_write_nothing_forbidden_and_do_not_stop_the_server(
    config: ServerConfig, pki_copy: Pki, caplog: pytest.LogCaptureFixture
) -> None:
    caplog.set_level(logging.DEBUG, logger="busvpn")
    seen = hostile_stream.Seen()
    sources, destinations = [CLIENT_IP, CLIENT_IP, "10.10.10.3"], [SERVER_IP, LAN_IP, "10.10.20.9"]

    @HOSTILE_EXAMPLES
    @hostile_stream.examples_of(EVERY_KIND)
    @given(stream=hostile_stream.frame_streams(sources, destinations))
    def examples(stream: bytes) -> None:
        serve_hostile_input(config, pki_copy, caplog, seen, stream)

    examples()
    # The guard against a test that proves nothing, and it is stricter than it was: every way of
    # ending was seen, among them both kinds of violation and each of the four CLOSE frames, and
    # packets did reach the device. A fixed example gives each kind in every run, the random ones
    # only add to it.
    hostile_stream.assert_every_kind_was_seen(seen, EVERY_KIND)
    assert seen.packets_written >= 10, seen


def test_arbitrary_bytes_after_the_login_write_nothing_forbidden_and_do_not_stop_the_server(
    config: ServerConfig, pki_copy: Pki, caplog: pytest.LogCaptureFixture
) -> None:
    caplog.set_level(logging.DEBUG, logger="busvpn")
    seen = hostile_stream.Seen()
    sources, destinations = [CLIENT_IP, CLIENT_IP, "10.10.10.3"], [SERVER_IP, LAN_IP, "10.10.20.9"]

    fixed = {kind: EVERY_KIND[kind] for kind in ("violation-framing", "open-cut")}

    @HOSTILE_EXAMPLES
    @hostile_stream.examples_of(fixed)
    @given(stream=hostile_stream.raw_streams(sources, destinations))
    def examples(stream: bytes) -> None:
        serve_hostile_input(config, pki_copy, caplog, seen, stream)

    examples()
    hostile_stream.assert_every_kind_was_seen(seen, fixed)  # a violation, a frame that is cut off
