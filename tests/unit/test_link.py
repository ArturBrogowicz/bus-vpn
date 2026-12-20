"""Unit tests of busvpn.link: real TLS 1.3 over TCP on 127.0.0.1, and a scripted fake socket.

Two kinds of test, because the module has two kinds of risk.

* The real ones (sections 2 to 6) run both ends of a connection in one thread, with the loop
  that the server will have: a selector, the link registered with link.events(), the TUN
  device (a fake) read only while the link has room. They answer "does it work under traffic
  and does it end properly?". Every run has a deadline and fails with the state of both sides
  instead of hanging.
* The scripted ones (section 7) feed the link with exactly the situations that are hard to
  provoke over a real connection: a send that takes only part of the data, WANT_READ coming
  from send(), WANT_WRITE coming from recv(), an end that arrives together with data.
"""

from __future__ import annotations

import logging
import random
import selectors
import socket
import ssl
import struct
import time
from collections import Counter, deque
from collections.abc import Callable, Iterable, Iterator
from dataclasses import dataclass, field
from ipaddress import IPv4Address, IPv4Network
from pathlib import Path
from selectors import EVENT_READ, EVENT_WRITE
from typing import TYPE_CHECKING, cast

import pytest

from busvpn import link as link_module
from busvpn.framing import CloseReason, Frame, FrameDecoder, FrameType, FramingError, encode
from busvpn.link import (
    MAX_DISCARD,
    OUTPUT_LIMIT,
    PACKETS_PER_CALL,
    WRITE_SIZE,
    Link,
    LinkClosed,
    discard_queued,
    frames_to_tun,
    keep_alive,
    receive_frames,
    tun_to_link,
)
from busvpn.packets import Drop, PacketRule
from busvpn.session import DEAD_AFTER, KEEPALIVE_INTERVAL, Heartbeat, Session
from busvpn.tls import client_context, server_context
from busvpn.tun import TunDevice

if TYPE_CHECKING:
    from conftest import Pki

SERVER_NAME = "vpn.bus.lab"
CLIENT_IP, SERVER_IP = "10.10.10.2", "10.10.10.1"
MTU = 1400
MAX_FRAME = 3 + MTU  # the largest frame that tun_to_link can add after the last has_room() check
DEADLINE = 20  # seconds; a stall must fail the test, not hang it


# ---- helpers: packets, sessions, the fake TUN device ------------------------------------------


def ipv4_packet(
    size: int, source: str = CLIENT_IP, destination: str = SERVER_IP, ident: int = 0
) -> bytes:
    """A valid IPv4 packet of exactly `size` bytes (20 to 1400); the payload is zeros."""
    header = struct.pack(
        "!BBHHHBBH4s4s",
        0x45,
        0,
        size,
        ident & 0xFFFF,
        0,
        64,
        17,
        0,
        IPv4Address(source).packed,
        IPv4Address(destination).packed,
    )
    return header + bytes(size - 20)


def random_packets(count: int, source: str, destination: str, seed: int) -> list[bytes]:
    """Valid packets of mixed sizes with random contents, so that a swapped or cut one shows."""
    rng = random.Random(seed)
    packed = (IPv4Address(source).packed, IPv4Address(destination).packed)
    packets = []
    for index in range(count):
        size = rng.randint(20, MTU)
        header = struct.pack("!BBHHHBBH4s4s", 0x45, 0, size, index & 0xFFFF, 0, 64, 17, 0, *packed)
        packets.append(header + rng.randbytes(size - 20))
    return packets


def host(address: str) -> IPv4Network:
    return IPv4Network(f"{address}/32")


def session_between(local: str, remote: str) -> Session:
    outbound = PacketRule((host(local),), (host(remote),), MTU)
    inbound = PacketRule((host(remote),), (host(local),), MTU)
    return Session("peer", outbound, inbound, now=0.0)


class FakeTun(TunDevice):
    """The two calls of TunDevice that the link steps use, without a kernel device."""

    def __init__(self, packets: Iterable[bytes] = ()) -> None:  # no super().__init__: no device
        self.queue = deque(packets)  # what the kernel would hand out on read()
        self.written: list[bytes] = []  # what reached the kernel
        self.refuse = False

    def read(self) -> bytes | None:
        return self.queue.popleft() if self.queue else None

    def write(self, packet: bytes) -> bool:
        if self.refuse:
            return False
        self.written.append(packet)
        return True


# ---- helpers: two real ends and the loop that drives them -------------------------------------


@dataclass(eq=False)
class Node:
    """One end of a connection: what the server or client program will own."""

    name: str
    sock: ssl.SSLSocket
    link: Link
    session: Session
    tun: FakeTun = field(default_factory=FakeTun)
    ready: bool = False  # handshake finished
    paused: bool = False  # a peer that stops reading: the loop does not look at this link
    error: Exception | None = None  # why this end stopped
    close_reason: CloseReason | None = None  # CLOSE frame received
    stats: Counter[str] = field(default_factory=Counter)
    sends: Counter[str] = field(default_factory=Counter)  # filled by spy_on_send

    @property
    def alive(self) -> bool:
        closed_by_the_test = self.sock.fileno() == -1
        return self.error is None and self.close_reason is None and not closed_by_the_test

    def wants_tun(self) -> bool:
        """The loop registers the TUN device for reading only while the link has room."""
        return self.alive and self.ready and bool(self.tun.queue) and self.link.has_room()


def spy_on_send(node: Node) -> None:
    """Count the sends that had to be repeated, and check that the repeat starts as before.

    OpenSSL requires exactly that after WANT_WRITE or WANT_READ; a link that sends other bytes
    on the retry corrupts the stream, or OpenSSL refuses it with "bad write retry".
    """
    real_send = node.sock.send
    failed: list[bytes] = []  # the data of the send that raised, until it is repeated

    def send(data: bytes) -> int:
        if failed:
            previous = failed.pop()
            if not data.startswith(previous):
                node.sends["different bytes on retry"] += 1
            if len(data) > len(previous):
                node.sends["retry with more data"] += 1
        try:
            sent = real_send(data)
        except (ssl.SSLWantWriteError, ssl.SSLWantReadError):
            node.sends["had to be repeated"] += 1
            failed.append(data)
            raise
        node.sends["accepted"] += 1
        return sent

    node.sock.send = send  # type: ignore[method-assign,assignment]


class Loop:
    """What the loop of the server will do, for any number of links in one thread."""

    def __init__(self, *nodes: Node) -> None:
        self.nodes = nodes
        self.selector = selectors.DefaultSelector()
        self.registered: set[Node] = set()
        for node in nodes:
            self.selector.register(node.link, EVENT_READ, node)
            self.registered.add(node)

    def step(self) -> None:
        for node in self.nodes:
            self.forget_if_over(node)
        alive = [node for node in self.nodes if node.alive]
        for node in alive:
            self.selector.modify(node.link, node.link.events(), node)
        # A link with a backlog must not wait for the network: select() with timeout 0.
        busy = any(n.wants_tun() or n.link.has_backlog() for n in alive if not n.paused)
        ready = {key.data for key, _ in self.selector.select(0 if busy else 0.02)}
        for node in alive:
            if node.paused:
                continue
            if node in ready or node.link.has_backlog():
                if node not in ready:
                    node.stats["served only because of has_backlog"] += 1
                self.serve(node)
            if node.wants_tun():
                self.guarded(node, lambda node=node: tun_to_link(node.tun, node.session, node.link))
            node.stats["max queued"] = max(node.stats["max queued"], node.link.queued)

    def serve(self, node: Node) -> None:
        """The socket is ready: take a handshake step, or receive and flush."""

        def work() -> None:
            if not node.ready:
                node.ready = node.link.handshake()
            if node.ready:
                frames = node.link.receive()
                node.close_reason = frames_to_tun(frames, node.session, node.tun)
                if node.close_reason is None:  # after CLOSE the session is over, nothing more
                    node.link.flush()

        self.guarded(node, work)

    def guarded(self, node: Node, work: Callable[[], None]) -> None:
        """Every end of a link is handled in one place: log it, close the link, remember why."""
        try:
            work()
        except (LinkClosed, FramingError) as exc:
            node.error = exc
        self.forget_if_over(node)

    def forget_if_over(self, node: Node) -> None:
        """After the end of a link the loop unregisters it and closes it, once."""
        if not node.alive and node in self.registered:
            self.registered.remove(node)
            self.selector.unregister(node.link)
            node.link.close()

    def run(self, until: Callable[[], bool], what: str, seconds: float = DEADLINE) -> None:
        """Run the loop until the condition holds. On the deadline fail with both states."""
        end = time.monotonic() + seconds
        while not until():
            if time.monotonic() > end:
                pytest.fail(f"stalled, waiting for: {what}\n{self.describe()}")
            self.step()

    def run_for(self, seconds: float) -> None:
        end = time.monotonic() + seconds
        while time.monotonic() < end:
            self.step()

    def describe(self) -> str:
        return "\n".join(
            f"  {n.name}: ready={n.ready} paused={n.paused} error={n.error!r} "
            f"close={n.close_reason!r} queued={n.link.queued} events={n.link.events()} "
            f"backlog={n.link.has_backlog()} tun: {len(n.tun.queue)} to read, "
            f"{len(n.tun.written)} written; {dict(n.stats)} {dict(n.sends)}"
            for n in self.nodes
        )


def tcp_pair(buffer: int | None = None) -> tuple[socket.socket, socket.socket]:
    """A connected pair over 127.0.0.1 (client side, server side). Not a socketpair: a real
    TCP connection, with its own window and its own way of saying that it is full."""
    listener, client = socket.socket(), socket.socket()
    if buffer is not None:  # small buffers, so that send() really meets a full socket
        for sock in (listener, client):  # the accepted socket inherits it from the listener
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_SNDBUF, buffer)
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, buffer)
    listener.bind(("127.0.0.1", 0))
    listener.listen(1)
    client.connect(listener.getsockname())
    server, _ = listener.accept()
    listener.close()
    return client, server


@pytest.fixture
def connect(pki: Pki) -> Iterator[Callable[..., tuple[Node, Node]]]:
    """connect(...) -> (client, server) nodes over real TCP and real TLS contexts of busvpn.tls.

    The handshake is not done yet. Every link is closed at the end of the test.
    """
    nodes: list[Node] = []

    def make(
        *,
        buffer: int | None = None,
        client_cert: tuple[Path, Path] | None = None,
        server_cert: tuple[Path, Path] | None = None,
    ) -> tuple[Node, Node]:
        server_ctx = server_context(pki.ca, *(server_cert or pki.server), pki.crl)
        client_ctx = client_context(pki.ca, *(client_cert or pki.client("client1")))
        raw_client, raw_server = tcp_pair(buffer)
        sockets = (
            client_ctx.wrap_socket(
                raw_client, server_hostname=SERVER_NAME, do_handshake_on_connect=False
            ),
            server_ctx.wrap_socket(raw_server, server_side=True, do_handshake_on_connect=False),
        )
        client = Node("client", sockets[0], Link(sockets[0]), session_between(CLIENT_IP, SERVER_IP))
        server = Node("server", sockets[1], Link(sockets[1]), session_between(SERVER_IP, CLIENT_IP))
        nodes.extend((client, server))
        return client, server

    yield make
    for node in nodes:
        node.link.close()


def established(
    connect: Callable[..., tuple[Node, Node]], **kwargs: object
) -> tuple[Node, Node, Loop]:
    """Two nodes with a finished handshake, and the loop that drives them."""
    client, server = connect(**kwargs)
    loop = Loop(client, server)
    loop.run(lambda: client.ready and server.ready, "both handshakes to finish", seconds=5)
    return client, server, loop


# ---- 1. the handshake, in both roles ----------------------------------------------------------


def test_the_handshake_finishes_in_both_roles_and_leaves_nodelay_on(
    connect: Callable[..., tuple[Node, Node]],
) -> None:
    client, server, _ = established(connect)
    for node in (client, server):
        assert node.sock.version() == "TLSv1.3"
        assert node.sock.getsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY) == 1
        assert node.link.events() == EVENT_READ  # nothing queued: only reading is needed
        assert not node.sock.getblocking()
    assert not client.error and not server.error


# What the client presents, what the server says about it, what the client reads (first read).
REFUSED_BY_SERVER = [
    ("expired", "it has expired", "it has expired"),
    ("revoked", "it has been revoked", "it has been revoked"),
    ("wrong-eku", "not meant for this use", "not meant for this use"),
    ("rogue-ca", "not issued by our root CA", "does not trust the CA"),
]


@pytest.mark.parametrize(("label", "server_text", "client_text"), REFUSED_BY_SERVER)
def test_a_refused_client_certificate_ends_both_links_with_the_reason(
    connect: Callable[..., tuple[Node, Node]],
    pki: Pki,
    label: str,
    server_text: str,
    client_text: str,
) -> None:
    client, server = connect(client_cert=pki.bad(label))
    Loop(client, server).run(
        lambda: client.error is not None and server.error is not None, "both ends to fail", 5
    )
    # The server refused during its handshake and knows why.
    assert isinstance(server.error, LinkClosed)
    assert server.error.refusal is not None and server_text in server.error.refusal
    assert str(server.error) == server.error.refusal
    # The client's handshake finished (TLS 1.3); the refusal came with its first read.
    assert client.ready
    assert isinstance(client.error, LinkClosed)
    assert client.error.refusal is not None and client_text in client.error.refusal
    assert "refused our certificate" in client.error.refusal


def test_a_server_certificate_for_another_name_is_refused_by_the_client(
    connect: Callable[..., tuple[Node, Node]], pki: Pki
) -> None:
    client, server = connect(server_cert=pki.bad("wrong-name"))
    Loop(client, server).run(
        lambda: client.error is not None and server.error is not None, "both ends to fail", 5
    )
    assert not client.ready  # the client refused before its handshake was over
    assert isinstance(client.error, LinkClosed)
    assert client.error.refusal is not None
    assert "does not match the configured server name" in client.error.refusal
    assert isinstance(server.error, LinkClosed)  # the server only gets the alert
    assert server.error.refusal is not None and "refused our certificate" in server.error.refusal


def test_a_link_without_refusal_has_none(connect: Callable[..., tuple[Node, Node]]) -> None:
    client, server, loop = established(connect)
    client.link.close()  # no CLOSE frame
    loop.run(lambda: server.error is not None, "the server to see the end", 5)
    assert isinstance(server.error, LinkClosed) and server.error.refusal is None


# ---- 2. both directions at once, with partial sends -------------------------------------------

PACKETS = 20_000


def test_20000_packets_each_way_at_the_same_time_arrive_once_in_order_unchanged(
    connect: Callable[..., tuple[Node, Node]],
) -> None:
    client, server, loop = established(connect, buffer=8192)
    up = random_packets(PACKETS, CLIENT_IP, SERVER_IP, seed=1)
    down = random_packets(PACKETS, SERVER_IP, CLIENT_IP, seed=2)
    client.tun.queue.extend(up)
    server.tun.queue.extend(down)
    for node in (client, server):
        spy_on_send(node)
    first_done: dict[str, int] = {}

    def finished() -> bool:
        # Fairness: when one direction is complete, the other must be well on its way.
        if len(server.tun.written) == PACKETS:
            first_done.setdefault("up done, down at", len(client.tun.written))
        if len(client.tun.written) == PACKETS:
            first_done.setdefault("down done, up at", len(server.tun.written))
        return len(server.tun.written) == PACKETS and len(client.tun.written) == PACKETS

    loop.run(finished, f"{PACKETS} packets in each direction")

    assert server.tun.written == up  # the same packets, the same order, nothing twice
    assert client.tun.written == down
    for node, other in ((client, server), (server, client)):
        assert node.error is None and node.link.queued == 0
        assert node.session.counters.outbound.packets == PACKETS
        assert other.session.counters.inbound.packets == PACKETS
        assert not other.session.counters.inbound.dropped
        # The test is only worth something if the socket really was full, and the retries were
        # exactly what OpenSSL wants.
        assert node.sends["had to be repeated"] > 100, dict(node.sends)
        assert node.sends["different bytes on retry"] == 0
        assert node.stats["max queued"] <= OUTPUT_LIMIT + MAX_FRAME
    assert min(first_done.values()) > PACKETS // 2, first_done


def test_a_send_blocked_on_a_short_tail_is_repeated_longer_after_more_was_queued(
    connect: Callable[..., tuple[Node, Node]],
) -> None:
    # Packets trickle in one at a time while the peer reads nothing. The first send that finds
    # the socket full holds a few frames; the next frames are queued behind them, so the repeat
    # is longer than the send that failed. OpenSSL allows it if the same bytes are in front.
    # Test 2 cannot show this: there the queue is always longer than one record when it blocks.
    client, server, loop = established(connect, buffer=8192)
    server.paused = True
    spy_on_send(client)
    packets = [ipv4_packet(1400, ident=i) for i in range(400)]  # 560 KB
    trickled = 0
    while client.sends["retry with more data"] < 3:
        client.link.send(encode(FrameType.DATA, packets[trickled]))
        client.link.flush()
        trickled += 1
        assert trickled < 40 and client.link.queued < OUTPUT_LIMIT, dict(client.sends)
    assert client.sends["different bytes on retry"] == 0

    client.tun.queue.extend(packets[trickled:])
    server.paused = False
    loop.run(lambda: len(server.tun.written) == len(packets), "all packets after the pause")
    assert server.tun.written == packets  # the stream is intact
    assert client.sends["different bytes on retry"] == 0


# ---- 3. a burst that ends in the middle of nothing --------------------------------------------


@pytest.fixture(params=["normal sizes", "small reads"])
def read_size(request: pytest.FixtureRequest, monkeypatch: pytest.MonkeyPatch) -> str:
    """The second variant reads 500 bytes at a time and only three times per call.

    A record is then never read to its end by a single recv(), so OpenSSL holds decrypted bytes
    that select() does not show: the situation that a loop built on select() alone loses.
    """
    if request.param == "small reads":
        monkeypatch.setattr(link_module, "READ_SIZE", 500)
        monkeypatch.setattr(link_module, "MAX_READS_PER_CALL", 3)
    return str(request.param)


def test_a_burst_followed_by_silence_is_received_without_another_network_event(
    connect: Callable[..., tuple[Node, Node]], read_size: str
) -> None:
    client, server, loop = established(connect)
    burst = [ipv4_packet(1400, ident=i) for i in range(20)]  # 28 KB: two records
    client.tun.queue.extend(burst)
    server.paused = True  # the data arrives in the kernel, nobody reads it yet
    loop.run(lambda: not client.tun.queue and client.link.queued == 0, "the burst to be sent", 5)
    loop.run_for(0.2)  # the client is silent from here on; no further bytes will arrive
    server.paused = False
    loop.run(lambda: len(server.tun.written) == len(burst), "the whole burst to be received", 5)
    assert server.tun.written == burst
    if read_size == "small reads":
        # OpenSSL held bytes that select() did not show, and the backlog is what found them.
        assert server.stats["served only because of has_backlog"] > 0
    # The last call may have stopped at its limit and only a further call can tell that nothing
    # more is waiting; after that the link is quiet and nobody has to be woken for it.
    loop.run(lambda: not server.link.has_backlog(), "the backlog to be gone", 5)
    assert server.error is None


# ---- 4. a peer that stops reading -------------------------------------------------------------


def test_a_peer_that_stops_reading_stops_the_tun_reads_and_everything_goes_on_later(
    connect: Callable[..., tuple[Node, Node]],
) -> None:
    client, server, loop = established(connect, buffer=8192)
    packets = [ipv4_packet(1400, ident=i) for i in range(2000)]  # 2.8 MB
    client.tun.queue.extend(packets)
    server.paused = True
    loop.run(lambda: not client.link.has_room(), "the output buffer to fill up", 5)

    left = len(client.tun.queue)
    assert left > 0  # we were stopped by the buffer, not by running out of packets
    loop.run_for(0.3)  # the peer still does not read
    assert len(client.tun.queue) == left  # the TUN device was not read in the meantime
    assert client.link.queued <= OUTPUT_LIMIT + MAX_FRAME  # the bound, and by how much it holds
    assert client.stats["max queued"] <= OUTPUT_LIMIT + MAX_FRAME
    assert not server.tun.written

    server.paused = False  # the peer reads again
    loop.run(lambda: len(server.tun.written) == len(packets), "all packets after the pause")
    assert server.tun.written == packets
    assert client.link.queued == 0 and client.link.has_room()
    assert client.stats["max queued"] <= OUTPUT_LIMIT + MAX_FRAME


def test_close_with_a_reason_does_not_wait_for_a_peer_that_does_not_read(
    connect: Callable[..., tuple[Node, Node]],
) -> None:
    client, server, loop = established(connect, buffer=8192)
    client.tun.queue.extend(ipv4_packet(1400) for _ in range(500))
    server.paused = True
    loop.run(lambda: not client.link.has_room(), "the output buffer to fill up", 5)
    started = time.monotonic()
    client.link.close(CloseReason.SHUTDOWN)
    assert time.monotonic() - started < 1  # best effort: the frame has no room, so it is lost
    assert client.sock.fileno() == -1  # but the socket is closed


# ---- 5. how a connection ends -----------------------------------------------------------------


@pytest.mark.parametrize("reason", list(CloseReason))
def test_a_close_frame_arrives_as_the_reason_and_is_a_clean_end(
    connect: Callable[..., tuple[Node, Node]], reason: CloseReason
) -> None:
    client, server, loop = established(connect)
    server.link.close(reason)
    loop.run(lambda: client.close_reason is not None, "the CLOSE frame", 5)
    assert client.close_reason is reason
    assert client.error is None  # not a lost connection


def test_data_sent_before_close_arrives_before_it(
    connect: Callable[..., tuple[Node, Node]],
) -> None:
    client, server, loop = established(connect)
    packets = [ipv4_packet(100 + i, SERVER_IP, CLIENT_IP, ident=i) for i in range(30)]
    for packet in packets:
        server.link.send(encode(FrameType.DATA, packet))
    server.link.close(CloseReason.SHUTDOWN)  # flushes the packets and the CLOSE frame together
    loop.run(lambda: client.close_reason is not None, "the CLOSE frame", 5)
    assert client.tun.written == packets


def test_a_break_without_close_is_a_lost_connection_not_a_clean_end(
    connect: Callable[..., tuple[Node, Node]],
) -> None:
    client, server, loop = established(connect)
    server.link.close()  # the process may have crashed: no CLOSE frame
    loop.run(lambda: client.error is not None, "the client to notice", 5)
    assert client.close_reason is None
    assert isinstance(client.error, LinkClosed) and client.error.refusal is None
    assert "connection lost" in str(client.error) and "no CLOSE frame" in str(client.error)


def test_a_reset_is_named_as_a_reset(connect: Callable[..., tuple[Node, Node]]) -> None:
    client, server, loop = established(connect)
    # SO_LINGER with a timeout of 0: close() sends RST instead of FIN, like a crashed machine
    # that comes back and does not know the connection.
    server.sock.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack("ii", 1, 0))
    server.link.close()
    loop.run(lambda: client.error is not None, "the client to notice", 5)
    assert isinstance(client.error, LinkClosed)
    assert "reset by the peer" in str(client.error)
    assert "no CLOSE frame" not in str(client.error)  # a different message from the quiet break


def test_a_peer_gone_while_we_write_is_reported_by_receive_not_by_flush(
    connect: Callable[..., tuple[Node, Node]],
) -> None:
    client, server, loop = established(connect)
    server.link.close()
    time.sleep(0.1)
    for _ in range(50):  # the first write after the FIN may still succeed; the RST answers it
        client.link.send(encode(FrameType.DATA, ipv4_packet(500)))
        client.link.flush()  # does not raise
        if client.link.has_backlog():  # the end is waiting, and select() will not say so
            break
        time.sleep(0.01)
    with pytest.raises(LinkClosed, match="reset by the peer while writing"):
        client.link.receive()


def test_a_peer_that_keeps_sending_still_gets_the_close_frame_that_replaces_it(
    connect: Callable[..., tuple[Node, Node]],
) -> None:
    # The server closes while data from the old client is still unread in its socket buffer, so
    # the kernel answers with a reset. The old client must still learn why: "replaced" means do
    # not reconnect, a mere reset would make it come back and replace the new session in turn.
    client, server, loop = established(connect, buffer=8192)
    server.paused = True
    client.tun.queue.extend(ipv4_packet(1400, ident=i) for i in range(300))
    loop.run(lambda: not client.link.has_room(), "the old client to fill its buffer", 5)
    server.link.close(CloseReason.REPLACED)
    loop.run(lambda: not client.alive, "the old client to notice", 5)
    assert client.close_reason is CloseReason.REPLACED
    assert client.error is None


GARBAGE = [
    pytest.param(b"\x09\x00\x01x", "unknown frame type 9", id="unknown-type"),
    pytest.param(b"\x01\xff\xff", "DATA frame with 65535 payload bytes", id="huge-length"),
    pytest.param(b"\x01\x00\x00", "DATA frame with 0 payload bytes", id="empty-data"),
    pytest.param(b"\x02" + b"\x00" * 3, "WELCOME frame with 0 payload bytes", id="bad-welcome"),
    pytest.param(
        encode(FrameType.DATA, ipv4_packet(40)) + b"\x00\x00\x00",
        "unknown frame type 0",
        id="after-a-good-frame",
    ),
]


@pytest.mark.parametrize(("garbage", "message"), GARBAGE)
def test_garbage_inside_tls_is_a_framing_error(
    connect: Callable[..., tuple[Node, Node]], garbage: bytes, message: str
) -> None:
    client, server, loop = established(connect)
    server.sock.setblocking(True)
    server.sock.sendall(garbage)  # a hostile peer does not have to use our Link
    loop.run(lambda: client.error is not None, "the client to refuse the stream", 5)
    assert isinstance(client.error, FramingError) and message in str(client.error)
    assert client.tun.written == []  # not even the good frame in front of the garbage


def test_the_end_of_the_stream_inside_a_frame_is_a_lost_connection(
    connect: Callable[..., tuple[Node, Node]],
) -> None:
    client, server, loop = established(connect)
    server.sock.setblocking(True)
    server.sock.sendall(b"\x01\x00\x28" + bytes(10))  # a DATA frame of 40 bytes, 10 arrive
    server.link.close()
    loop.run(lambda: client.error is not None, "the client to notice", 5)
    assert isinstance(client.error, LinkClosed) and "no CLOSE frame" in str(client.error)


# ---- 6. the end during the handshake, and closing twice ---------------------------------------


def test_a_client_that_leaves_during_the_handshake_ends_the_server_link(
    connect: Callable[..., tuple[Node, Node]],
) -> None:
    client, server = connect()
    loop = Loop(server)  # the client never takes a step: it connected and went away
    client.sock.close()
    loop.run(lambda: server.error is not None, "the server to notice", 5)
    assert isinstance(server.error, LinkClosed) and server.error.refusal is None
    assert "connection lost" in str(server.error)
    assert "during the TLS handshake" in str(server.error)


def test_a_server_that_leaves_during_the_handshake_ends_the_client_link(
    connect: Callable[..., tuple[Node, Node]],
) -> None:
    client, server = connect()
    loop = Loop(client)
    server.sock.close()
    loop.run(lambda: client.error is not None, "the client to notice", 5)
    assert isinstance(client.error, LinkClosed) and not client.ready
    assert "during the TLS handshake" in str(client.error)


def test_something_that_is_not_tls_is_a_tls_error_not_a_refusal(
    connect: Callable[..., tuple[Node, Node]],
) -> None:
    client, server = connect()
    loop = Loop(server)
    plain = socket.fromfd(client.sock.fileno(), socket.AF_INET, socket.SOCK_STREAM)  # a dup
    plain.sendall(b"GET / HTTP/1.0\r\n\r\n")  # what a port scanner or a browser would send
    loop.run(lambda: server.error is not None, "the server to refuse it", 5)
    assert isinstance(server.error, LinkClosed) and server.error.refusal is None
    assert "TLS error during the TLS handshake" in str(server.error)
    plain.close()


def test_close_twice_is_harmless_with_or_without_a_reason(
    connect: Callable[..., tuple[Node, Node]],
) -> None:
    client, server, loop = established(connect)
    client.link.close(CloseReason.SHUTDOWN)
    client.link.close(CloseReason.SHUTDOWN)
    client.link.close()
    loop.run(lambda: server.close_reason is not None, "the CLOSE frame", 5)
    assert server.close_reason is CloseReason.SHUTDOWN  # sent once, by the first call
    server.link.close()
    server.link.close(CloseReason.BUSY)


def test_close_before_the_handshake_is_over_sends_nothing_and_does_not_fail(
    connect: Callable[..., tuple[Node, Node]],
) -> None:
    client, server = connect()
    client.link.close(CloseReason.SHUTDOWN)  # no TLS yet, so no CLOSE frame can be written
    client.link.close()
    loop = Loop(server)
    loop.run(lambda: server.error is not None, "the server to notice", 5)
    assert "during the TLS handshake" in str(server.error)


# ---- 7. frames_to_tun -------------------------------------------------------------------------


def data(size: int = 100, ident: int = 0) -> tuple[FrameType, bytes]:
    return FrameType.DATA, ipv4_packet(size, SERVER_IP, CLIENT_IP, ident)


def test_frames_to_tun_writes_data_in_order_and_ignores_keepalive() -> None:
    tun, session = FakeTun(), session_between(CLIENT_IP, SERVER_IP)
    frames = [data(ident=1), (FrameType.KEEPALIVE, b""), data(ident=2), data(ident=3)]
    assert frames_to_tun(frames, session, tun) is None
    assert tun.written == [frames[0][1], frames[2][1], frames[3][1]]
    assert session.counters.inbound.packets == 3


@pytest.mark.parametrize("reason", list(CloseReason))
def test_frames_to_tun_reports_close_and_stops_there(reason: CloseReason) -> None:
    tun, session = FakeTun(), session_between(CLIENT_IP, SERVER_IP)
    frames = [data(ident=1), (FrameType.CLOSE, bytes([reason])), data(ident=2)]
    assert frames_to_tun(frames, session, tun) is reason
    assert tun.written == [frames[0][1]]  # what comes after CLOSE is not processed


def test_a_welcome_after_login_is_a_protocol_violation() -> None:
    tun, session = FakeTun(), session_between(CLIENT_IP, SERVER_IP)
    welcome = (FrameType.WELCOME, bytes(12))
    with pytest.raises(FramingError, match="WELCOME frame after login"):
        frames_to_tun([data(ident=1), welcome, data(ident=2)], session, tun)
    assert len(tun.written) == 1  # the loop closes the session; nothing is written after it


def test_frames_to_tun_drops_what_the_session_refuses_and_counts_it() -> None:
    tun, session = FakeTun(), session_between(CLIENT_IP, SERVER_IP)
    spoofed = (FrameType.DATA, ipv4_packet(100, "10.10.20.9", CLIENT_IP))
    assert frames_to_tun([spoofed, data()], session, tun) is None
    assert len(tun.written) == 1
    assert session.counters.inbound.dropped == {Drop.BAD_SOURCE: 1}


def test_a_packet_the_kernel_refuses_is_counted_and_does_not_stop_the_rest() -> None:
    tun, session = FakeTun(), session_between(CLIENT_IP, SERVER_IP)
    tun.refuse = True
    assert frames_to_tun([data(ident=1), data(ident=2)], session, tun) is None
    tun.refuse = False
    assert frames_to_tun([data(ident=3)], session, tun) is None
    inbound = session.counters.inbound
    assert inbound.dropped == {Drop.KERNEL_REFUSED: 2}
    assert inbound.packets == 1 and inbound.byte_count == 100  # only what reached the kernel


# ---- 8. scripted socket: what is hard to provoke over a real connection -----------------------


class FakeSocket:
    """Stands in for an SSLSocket. Answers follow a script; it records what was sent.

    Like OpenSSL it insists that a send that raised WANT_READ or WANT_WRITE is repeated with the
    same bytes in front. A link that does anything else fails here with an AssertionError.
    """

    server_side = False  # a link of the client; a test of the server's end sets it

    def __init__(self) -> None:
        self.handshake_steps: deque[Exception | None] = deque()
        self.incoming: deque[bytes | Exception] = deque()  # empty: recv raises WANT_READ
        self.send_plan: deque[int | Exception] = deque()  # empty: send takes everything
        self.sent = bytearray()
        self.send_calls: list[bytes] = []
        self.options: dict[tuple[int, int], int] = {}
        self.closed = False
        self.failed_send: bytes | None = None

    def setblocking(self, flag: bool) -> None:
        assert flag is False

    def setsockopt(self, level: int, name: int, value: int) -> None:
        self.options[(level, name)] = value

    def fileno(self) -> int:
        return -1 if self.closed else 42

    def version(self) -> str:
        return "TLSv1.3"

    def cipher(self) -> tuple[str, str, int]:
        return ("FAKE", "TLSv1.3", 256)

    def do_handshake(self) -> None:
        step = self.handshake_steps.popleft() if self.handshake_steps else None
        if step is not None:
            raise step

    def recv(self, size: int) -> bytes:
        if not self.incoming:
            raise ssl.SSLWantReadError("nothing more")
        item = self.incoming.popleft()
        if isinstance(item, Exception):
            raise item
        if len(item) > size:  # a short read: the rest stays for the next call
            self.incoming.appendleft(item[size:])
            item = item[:size]
        return item

    def send(self, data: bytes) -> int:
        if self.failed_send is not None:
            assert data.startswith(self.failed_send), "a repeated send must start as before"
            self.failed_send = None
        self.send_calls.append(bytes(data))
        plan = self.send_plan.popleft() if self.send_plan else len(data)
        if isinstance(plan, Exception):
            self.failed_send = bytes(data)
            raise plan
        accepted = min(plan, len(data))
        self.sent += data[:accepted]
        return accepted

    def close(self) -> None:
        self.closed = True


def fake_link(established: bool = True) -> tuple[Link, FakeSocket]:
    fake = FakeSocket()
    link = Link(cast(ssl.SSLSocket, fake))
    if established:
        assert link.handshake()
    return link, fake


def frame_bytes(*packets: bytes) -> bytes:
    return b"".join(encode(FrameType.DATA, packet) for packet in packets)


WANT_READ, WANT_WRITE = ssl.SSLWantReadError("r"), ssl.SSLWantWriteError("w")


def receive_all(link: Link) -> list[Frame]:
    """What the loop gets from receive() when it calls again for as long as there is a backlog."""
    frames = link.receive()
    while link.has_backlog():
        frames += link.receive()
    return frames


def test_nodelay_is_set_on_the_socket() -> None:
    _, fake = fake_link()
    assert fake.options[(socket.IPPROTO_TCP, socket.TCP_NODELAY)] == 1


def test_events_follow_what_the_last_attempt_waited_for() -> None:
    link, fake = fake_link(established=False)
    assert link.events() == EVENT_READ | EVENT_WRITE  # unknown before the first step
    fake.handshake_steps.extend([WANT_READ, WANT_WRITE, WANT_READ, None])
    assert not link.handshake() and link.events() == EVENT_READ
    assert not link.handshake() and link.events() == EVENT_WRITE  # the handshake needs to write
    assert not link.handshake() and link.events() == EVENT_READ
    assert link.handshake() and link.events() == EVENT_READ  # established: reading only

    fake.incoming.append(WANT_WRITE)  # recv needs the socket to be writable (key update)
    assert link.receive() == []
    assert link.events() == EVENT_WRITE  # not READ: a readable socket would only spin
    assert link.receive() == []  # the script is empty: recv says WANT_READ again
    assert link.events() == EVENT_READ


def test_a_send_that_needs_the_socket_readable_asks_for_reading() -> None:
    link, fake = fake_link()
    link.send(frame_bytes(ipv4_packet(100)))
    fake.send_plan.append(WANT_READ)
    link.flush()
    assert link.events() == EVENT_READ  # not WRITE: writing again would fail the same way
    fake.send_plan.append(WANT_WRITE)
    link.flush()
    assert link.events() == EVENT_READ | EVENT_WRITE
    link.flush()  # takes everything now
    assert link.queued == 0
    assert link.events() == EVENT_READ  # nothing queued: no interest in writing


def test_write_interest_stays_while_something_is_queued_and_goes_with_it() -> None:
    link, fake = fake_link()
    assert link.events() == EVENT_READ
    link.send(frame_bytes(ipv4_packet(100)))
    assert link.events() == EVENT_READ | EVENT_WRITE  # queued: ask to be told when writable
    fake.send_plan.append(WANT_WRITE)
    link.flush()
    assert link.events() == EVENT_READ | EVENT_WRITE
    link.flush()
    assert link.events() == EVENT_READ


def test_a_partial_send_keeps_the_rest_in_front_and_in_order() -> None:
    link, fake = fake_link()
    packets = [ipv4_packet(200 + i, ident=i) for i in range(10)]
    for packet in packets:
        link.send(encode(FrameType.DATA, packet))
    expected = frame_bytes(*packets)
    fake.send_plan.extend([100, 333, 1, WANT_WRITE, 5000])  # takes some, blocks, takes some
    link.flush()
    assert link.queued == len(expected) - 100 - 333 - 1  # stopped by WANT_WRITE
    link.flush()
    assert link.queued == 0
    assert bytes(fake.sent) == expected  # nothing lost, nothing twice, same order


def test_a_blocked_send_is_repeated_with_the_same_bytes_even_if_more_was_queued() -> None:
    link, fake = fake_link()
    link.send(frame_bytes(ipv4_packet(100)))
    fake.send_plan.append(WANT_WRITE)
    link.flush()
    link.send(frame_bytes(ipv4_packet(200)))  # arrives while the first is waiting
    link.flush()  # FakeSocket asserts that the repeat starts with the first bytes
    assert bytes(fake.sent) == frame_bytes(ipv4_packet(100), ipv4_packet(200))


def test_a_long_queue_goes_out_in_pieces_of_one_record() -> None:
    link, fake = fake_link()
    packets = [ipv4_packet(1400, ident=i) for i in range(40)]  # 56 KB
    for packet in packets:
        link.send(encode(FrameType.DATA, packet))
    link.flush()
    assert all(len(call) <= WRITE_SIZE for call in fake.send_calls)
    assert len(fake.send_calls) == -(-len(fake.sent) // WRITE_SIZE)  # full records, then the tail
    assert bytes(fake.sent) == frame_bytes(*packets)


def test_a_batch_of_small_packets_leaves_in_one_send() -> None:
    link, fake = fake_link()
    tun = FakeTun(ipv4_packet(100, SERVER_IP, CLIENT_IP, i) for i in range(10))
    tun_to_link(tun, session_between(SERVER_IP, CLIENT_IP), link)
    assert len(fake.send_calls) == 1  # ten packets, one record: not ten
    assert len(fake.sent) == 10 * (3 + 100)


def test_tun_to_link_sends_what_the_session_allows_and_counts_the_rest() -> None:
    link, fake = fake_link()
    good = ipv4_packet(100, SERVER_IP, CLIENT_IP)
    spoofed = ipv4_packet(100, "10.10.20.9", CLIENT_IP)
    session = session_between(SERVER_IP, CLIENT_IP)
    tun_to_link(FakeTun([good, spoofed, b"\x60" + bytes(39), good]), session, link)
    assert bytes(fake.sent) == frame_bytes(good, good)
    assert session.counters.outbound.dropped == {Drop.BAD_SOURCE: 1, Drop.NOT_IPV4: 1}


def test_tun_to_link_reads_at_most_its_limit_and_leaves_the_rest_for_the_next_call() -> None:
    link, fake = fake_link()
    packets = [ipv4_packet(60, SERVER_IP, CLIENT_IP, i) for i in range(PACKETS_PER_CALL + 10)]
    tun, session = FakeTun(packets), session_between(SERVER_IP, CLIENT_IP)
    tun_to_link(tun, session, link)
    assert len(tun.queue) == 10  # the kernel still has them, so select() reports the TUN again
    tun_to_link(tun, session, link)
    assert not tun.queue
    assert bytes(fake.sent) == frame_bytes(*packets)


def test_tun_to_link_stops_reading_when_the_link_is_full_and_goes_on_when_it_has_room() -> None:
    link, fake = fake_link()
    packets = [ipv4_packet(1400, SERVER_IP, CLIENT_IP, i) for i in range(300)]  # 420 KB
    tun, session = FakeTun(packets), session_between(SERVER_IP, CLIENT_IP)
    fake.send_plan.append(WANT_WRITE)  # the socket is full and stays full for now
    fake.send_plan.extend([WANT_WRITE] * 10)
    for _ in range(10):
        tun_to_link(tun, session, link)
    assert not link.has_room()
    assert OUTPUT_LIMIT <= link.queued <= OUTPUT_LIMIT + MAX_FRAME  # the bound, and its excess
    left = len(tun.queue)
    tun_to_link(tun, session, link)
    assert len(tun.queue) == left  # no room: nothing read

    fake.send_plan.clear()  # the socket drains
    while tun.queue:
        link.flush()
        tun_to_link(tun, session, link)
    link.flush()
    assert link.has_room() and link.queued == 0
    assert bytes(fake.sent) == frame_bytes(*packets)


def test_receive_stops_at_its_limit_and_has_backlog_until_it_has_read_everything() -> None:
    link, fake = fake_link()
    packets = [ipv4_packet(100, ident=i) for i in range(link_module.MAX_READS_PER_CALL * 3)]
    fake.incoming.extend(encode(FrameType.DATA, packet) for packet in packets)  # one per recv
    received = []
    calls = 0
    while True:
        frames = link.receive()
        calls += 1
        received += [payload for _, payload in frames]
        if not link.has_backlog():
            break
    assert received == packets
    assert calls == 4  # three calls stopped by the limit, the fourth one found nothing more
    assert link.events() == EVENT_READ


def test_a_link_asked_again_after_a_framing_error_does_not_read_on() -> None:
    link, fake = fake_link()
    fake.incoming.extend([b"\x09\x00\x00", frame_bytes(ipv4_packet(100))])
    with pytest.raises(FramingError, match="unknown frame type 9"):
        link.receive()
    with pytest.raises(FramingError, match="the stream is broken"):
        link.receive()  # the good frame behind the garbage is not delivered


def test_a_frame_cut_into_pieces_is_delivered_when_it_is_complete() -> None:
    link, fake = fake_link()
    wire = frame_bytes(ipv4_packet(300))
    fake.incoming.extend([wire[:1], wire[1:2], wire[2:100]])
    assert receive_all(link) == []
    fake.incoming.append(wire[100:])
    assert receive_all(link) == [(FrameType.DATA, ipv4_packet(300))]


def test_frames_that_came_before_the_end_are_returned_and_the_end_comes_next() -> None:
    link, fake = fake_link()
    fake.incoming.extend([frame_bytes(ipv4_packet(100, ident=1)), b""])
    assert link.receive() == [(FrameType.DATA, ipv4_packet(100, ident=1))]
    assert link.has_backlog()  # the end is waiting, and select() will not say so
    with pytest.raises(LinkClosed, match="no CLOSE frame"):
        link.receive()
    with pytest.raises(LinkClosed):  # and it stays the end
        link.receive()


def test_close_with_a_reason_sends_one_close_frame_and_closes_the_socket() -> None:
    link, fake = fake_link()
    link.close(CloseReason.REPLACED)
    assert FrameDecoder().feed(bytes(fake.sent)) == [
        (FrameType.CLOSE, bytes([CloseReason.REPLACED]))
    ]
    assert fake.closed
    link.close(CloseReason.REPLACED)  # no second frame
    assert len(fake.send_calls) == 1


def test_close_survives_a_connection_that_is_already_gone() -> None:
    link, fake = fake_link()
    fake.send_plan.append(BrokenPipeError(32, "Broken pipe"))
    link.close(CloseReason.SHUTDOWN)
    assert fake.closed


@pytest.mark.parametrize(
    ("error", "expected"),
    [
        (ConnectionResetError(104, "Connection reset by peer"), "reset by the peer"),
        (BrokenPipeError(32, "Broken pipe"), "reset by the peer"),
        (TimeoutError(110, "Connection timed out"), "Connection timed out"),
        (ssl.SSLEOFError(8, "EOF occurred"), "no CLOSE frame"),
        (ssl.SSLZeroReturnError(6, "closed"), "no CLOSE frame"),
    ],
)
def test_every_socket_error_becomes_one_link_closed_with_a_sentence(
    error: OSError, expected: str
) -> None:
    link, fake = fake_link()
    fake.incoming.append(error)
    with pytest.raises(LinkClosed, match="connection lost") as caught:
        link.receive()
    assert expected in str(caught.value)
    link, fake = fake_link()
    fake.send_plan.append(error)
    link.send(frame_bytes(ipv4_packet(100)))
    link.flush()  # the end of the connection is reported by receive(), after any frames
    with pytest.raises(LinkClosed, match="connection lost") as caught:
        link.receive()
    assert "while writing" in str(caught.value)


def ssl_error(reason: str) -> ssl.SSLError:
    """An error as OpenSSL raises it: the reason is an attribute and part of the text."""
    error = ssl.SSLError(1, f"[SSL: {reason}] text of OpenSSL")
    error.reason = reason
    return error


# `final` is what the reconnect loop reads (T14, D32): did the real peer say no? A value, not
# text. Only what the keys protect can say it: an alert after the handshake. Everything that
# somebody on the network can cause is not final: a reset, silence, a damaged record, a peer that
# does not speak TLS 1.3 (or something that pretends not to).
@pytest.mark.parametrize(
    ("error", "final"),
    [
        (ConnectionResetError(104, "Connection reset by peer"), False),
        (BrokenPipeError(32, "Broken pipe"), False),
        (TimeoutError(110, "Connection timed out"), False),
        (OSError(113, "No route to host"), False),
        (ssl.SSLEOFError(8, "EOF occurred"), False),  # a silent break
        (ssl.SSLZeroReturnError(6, "closed"), False),
        (ssl_error("WRONG_VERSION_NUMBER"), False),
        (ssl_error("TLSV1_ALERT_PROTOCOL_VERSION"), False),
        (ssl_error("DECRYPTION_FAILED_OR_BAD_RECORD_MAC"), False),  # a damaged record
        # An alert that arrives after the handshake is protected by the keys of the connection.
        (ssl_error("SSLV3_ALERT_CERTIFICATE_REVOKED"), True),
        (ssl_error("TLSV13_ALERT_CERTIFICATE_REQUIRED"), True),
    ],
)
def test_the_end_of_a_connection_says_whether_trying_again_can_help(
    error: OSError, final: bool
) -> None:
    link, fake = fake_link()
    fake.incoming.append(error)
    with pytest.raises(LinkClosed) as caught:
        link.receive()
    assert caught.value.final is final


def test_a_refusal_is_a_text_and_final_is_a_decision_of_its_own() -> None:
    # Before D32 a refusal was final by itself. Now the one who creates the end decides.
    assert LinkClosed("refused", refusal="it has expired").final is False
    assert LinkClosed("a lost connection").final is False
    assert LinkClosed("the server said no", final=True).final is True


def test_a_certificate_alert_after_the_handshake_is_final_and_in_the_handshake_it_is_not(
    connect: Callable[..., tuple[Node, Node]], pki: Pki
) -> None:
    client, server = connect(client_cert=pki.bad("revoked"))
    Loop(client, server).run(
        lambda: client.error is not None and server.error is not None, "both ends to fail", 5
    )
    # The client's handshake had finished: the alert is the answer of the real server.
    assert client.ready
    assert isinstance(client.error, LinkClosed) and client.error.final
    assert client.error.refusal is not None
    # The server saw the problem in its own handshake. It does not reconnect; the value is not
    # final because nothing in the handshake is proven, and its text is unchanged.
    assert isinstance(server.error, LinkClosed) and not server.error.final
    assert server.error.refusal is not None


ALERT_IN_HANDSHAKE = ssl_error("SSLV3_ALERT_CERTIFICATE_REVOKED")


def test_an_alert_in_the_handshake_of_the_client_is_not_final_and_does_not_blame_the_server() -> (
    None
):
    # Anybody can send `15 03 03 00 02 02 2c` in answer to a ClientHello (D32, T13 F5).
    link, fake = fake_link(established=False)
    fake.handshake_steps.append(ALERT_IN_HANDSHAKE)
    with pytest.raises(LinkClosed) as caught:
        link.handshake()
    sentence = str(caught.value)
    assert (
        "received the TLS alert SSLV3_ALERT_CERTIFICATE_REVOKED during the TLS handshake"
        in sentence
    )
    assert "not proven that the server sent it" in sentence
    assert "refused" not in sentence  # no claim about what the server did or did not accept
    assert not caught.value.final and caught.value.refusal is None


def test_an_alert_in_the_handshake_of_the_server_keeps_its_sentence_for_the_log() -> None:
    link, fake = fake_link(established=False)
    fake.server_side = True
    fake.handshake_steps.append(ALERT_IN_HANDSHAKE)
    with pytest.raises(LinkClosed) as caught:
        link.handshake()
    assert str(caught.value) == "The peer refused our certificate: it has been revoked."
    assert caught.value.refusal == str(caught.value)
    assert not caught.value.final


def test_a_certificate_of_the_server_that_the_client_refuses_is_not_final_either() -> None:
    # Our own verdict, and certain; but whoever sits on the path can show a certificate.
    error = ssl.SSLCertVerificationError(1, "[SSL: CERTIFICATE_VERIFY_FAILED] text of OpenSSL")
    error.verify_code, error.verify_message = 62, "Hostname mismatch"
    link, fake = fake_link(established=False)
    fake.handshake_steps.append(error)
    with pytest.raises(LinkClosed) as caught:
        link.handshake()
    assert "does not match the configured server name" in str(caught.value)
    assert caught.value.refusal is not None and not caught.value.final


def test_a_tls_error_in_the_handshake_is_not_final_and_keeps_its_hint() -> None:
    link, fake = fake_link(established=False)
    fake.handshake_steps.append(ssl_error("WRONG_VERSION_NUMBER"))
    with pytest.raises(LinkClosed, match="needs a peer that speaks TLS 1.3") as caught:
        link.handshake()
    assert not caught.value.final


def test_a_tls_version_that_does_not_fit_is_named_in_the_sentence() -> None:
    link, fake = fake_link()
    fake.incoming.append(ssl_error("TLSV1_ALERT_PROTOCOL_VERSION"))
    with pytest.raises(LinkClosed, match="needs a peer that speaks TLS 1.3"):
        link.receive()
    link, fake = fake_link()
    fake.incoming.append(ssl_error("DECRYPTION_FAILED_OR_BAD_RECORD_MAC"))
    with pytest.raises(LinkClosed) as caught:  # another TLS error: no hint
        link.receive()
    assert "TLS 1.3" not in str(caught.value) and not caught.value.final


def test_a_close_frame_that_arrived_before_a_failed_write_is_delivered_first() -> None:
    link, fake = fake_link()
    fake.incoming.append(encode(FrameType.CLOSE, bytes([CloseReason.BUSY])))
    fake.send_plan.append(BrokenPipeError(32, "Broken pipe"))
    link.send(frame_bytes(ipv4_packet(100)))
    link.flush()
    assert link.has_backlog()
    assert link.receive() == [(FrameType.CLOSE, bytes([CloseReason.BUSY]))]
    with pytest.raises(LinkClosed, match="reset by the peer while writing"):
        link.receive()


def test_nothing_is_written_to_a_connection_that_is_known_to_be_over() -> None:
    link, fake = fake_link()
    fake.incoming.append(b"")
    with pytest.raises(LinkClosed):
        link.receive()
    link.send(frame_bytes(ipv4_packet(100)))
    link.flush()
    assert fake.send_calls == []


def test_the_log_has_the_connection_events_and_never_packet_contents(
    caplog: pytest.LogCaptureFixture,
) -> None:
    with caplog.at_level(logging.DEBUG, logger="busvpn.link"):
        link, fake = fake_link()
        secret = b"SECRET-PAYLOAD-" * 3
        packet = ipv4_packet(20 + len(secret))[:20] + secret
        link.send(encode(FrameType.DATA, packet))
        link.flush()
        link.close(CloseReason.SHUTDOWN)
    assert "TLS handshake finished" in caplog.text and "link closed" in caplog.text
    assert "SECRET" not in caplog.text


# ---- 9. keepalive and dead peer detection ------------------------------------------------------
#
# The time is a number that the test passes in; nothing here sleeps.

KEEPALIVE = encode(FrameType.KEEPALIVE)


def test_tun_to_link_says_whether_it_queued_a_frame() -> None:
    link, _ = fake_link()
    session = session_between(SERVER_IP, CLIENT_IP)
    assert not tun_to_link(FakeTun([]), session, link)  # nothing to read
    spoofed = ipv4_packet(100, "10.10.20.9", CLIENT_IP)
    assert not tun_to_link(FakeTun([spoofed]), session, link)  # read, but dropped: nothing sent
    assert tun_to_link(FakeTun([spoofed, ipv4_packet(100, SERVER_IP, CLIENT_IP)]), session, link)


def test_keep_alive_sends_one_keepalive_frame_after_the_interval_and_not_before() -> None:
    link, fake = fake_link()
    beat = Heartbeat(0.0)
    keep_alive(link, beat, KEEPALIVE_INTERVAL - 0.01)
    link.flush()
    assert bytes(fake.sent) == b""
    keep_alive(link, beat, KEEPALIVE_INTERVAL)
    link.flush()
    assert bytes(fake.sent) == KEEPALIVE
    keep_alive(link, beat, KEEPALIVE_INTERVAL + 1)  # sent a moment ago: not again
    link.flush()
    assert bytes(fake.sent) == KEEPALIVE
    keep_alive(link, beat, 2 * KEEPALIVE_INTERVAL)
    link.flush()
    assert bytes(fake.sent) == KEEPALIVE * 2


def test_a_frame_that_was_sent_instead_postpones_the_keepalive() -> None:
    link, fake = fake_link()
    beat = Heartbeat(0.0)
    beat.frame_sent(4.0)  # what the loop does after tun_to_link() has queued a DATA frame
    keep_alive(link, beat, 8.0)
    link.flush()
    assert bytes(fake.sent) == b""


def test_keep_alive_adds_nothing_while_the_socket_has_not_taken_the_output() -> None:
    # A peer that does not read: the socket is full, our frame waits. One KEEPALIVE every 5 s on
    # top of it would let the buffer grow for as long as the peer cares to keep the session.
    link, fake = fake_link()
    fake.send_plan.extend([WANT_WRITE] * 1000)
    link.send(frame_bytes(ipv4_packet(100, SERVER_IP, CLIENT_IP)))
    link.flush()
    queued = link.queued
    assert queued == 3 + 100
    beat = Heartbeat(0.0)
    for minute in range(1, 61):  # an hour of 5 s steps would be the same
        keep_alive(link, beat, 60.0 * minute)
        link.flush()
    assert link.queued == queued
    assert fake.sent == b""

    fake.send_plan.clear()  # the peer reads again
    link.flush()
    assert link.queued == 0
    keep_alive(link, beat, 3600.0)  # and now the keepalive is due, as it has been for an hour
    link.flush()
    assert bytes(fake.sent).endswith(KEEPALIVE)


def test_keep_alive_logs_at_debug_level_and_never_more_than_it_sends(
    caplog: pytest.LogCaptureFixture,
) -> None:
    link, _ = fake_link()
    beat = Heartbeat(0.0)
    with caplog.at_level(logging.DEBUG, logger="busvpn.link"):
        keep_alive(link, beat, 1.0)
        keep_alive(link, beat, 5.0)
    assert [r.levelname for r in caplog.records] == ["DEBUG"]
    assert "KEEPALIVE" in caplog.text


def test_receive_frames_returns_the_frames_and_counts_them_as_a_sign_of_life() -> None:
    link, fake = fake_link()
    fake.incoming.append(KEEPALIVE)
    beat = Heartbeat(0.0)
    assert receive_frames(link, beat, 12.0, "the server") == [(FrameType.KEEPALIVE, b"")]
    assert not beat.peer_silent(12.0 + DEAD_AFTER - 0.01)  # the silence is counted from 12 s
    assert beat.peer_silent(12.0 + DEAD_AFTER)


def test_any_frame_is_a_sign_of_life_not_only_keepalive() -> None:
    link, fake = fake_link()
    fake.incoming.append(frame_bytes(ipv4_packet(100)))
    beat = Heartbeat(0.0)
    receive_frames(link, beat, 14.0, "the server")
    assert not beat.peer_silent(20.0)


def test_nothing_arrives_for_the_dead_time_and_the_connection_is_lost() -> None:
    link, _ = fake_link()
    beat = Heartbeat(0.0)
    assert receive_frames(link, beat, DEAD_AFTER - 0.01, "the server") == []
    with pytest.raises(LinkClosed) as caught:
        receive_frames(link, beat, DEAD_AFTER, "the server")
    assert str(caught.value) == (
        "connection lost: nothing has arrived from the server for 15 s, "
        "the network or the server is probably down"
    )
    # Not final: the network may be back at the next try. A refusal it is not.
    assert not caught.value.final and caught.value.refusal is None


def test_the_sentence_names_the_other_side_for_the_server_too() -> None:
    link, _ = fake_link()
    with pytest.raises(LinkClosed, match="nothing has arrived from the client for 15 s"):
        receive_frames(link, Heartbeat(0.0), 15.0, "the client")


def test_what_is_waiting_in_the_socket_is_read_before_the_peer_is_declared_dead() -> None:
    # This program was frozen for a minute (laptop asleep, SIGSTOP). The peer's keepalives are
    # waiting in the socket, and the clock says that nothing arrived for 60 s. The session is good.
    link, fake = fake_link()
    fake.incoming.extend([KEEPALIVE, KEEPALIVE, KEEPALIVE])
    beat = Heartbeat(0.0)
    assert beat.peer_silent(60.0)  # by the clock alone it would be over
    frames = receive_frames(link, beat, 60.0, "the server")
    assert frames == [(FrameType.KEEPALIVE, b"")] * 3
    assert not beat.peer_silent(60.0)
    assert receive_frames(link, beat, 61.0, "the server") == []  # and it goes on


def test_a_pause_is_not_forgiven_twice() -> None:
    # After the frames that were waiting, the silence starts again from that moment: a peer that
    # sends nothing more is dead 15 s later, not never.
    link, fake = fake_link()
    fake.incoming.append(KEEPALIVE)
    beat = Heartbeat(0.0)
    receive_frames(link, beat, 60.0, "the server")
    with pytest.raises(LinkClosed, match="nothing has arrived"):
        receive_frames(link, beat, 60.0 + DEAD_AFTER, "the server")


def test_the_end_of_the_connection_is_reported_as_it_is_not_as_silence() -> None:
    # A peer that ended the connection gets its own sentence, also after a long silence.
    link, fake = fake_link()
    fake.incoming.append(b"")
    with pytest.raises(LinkClosed, match="the peer ended the connection while reading"):
        receive_frames(link, Heartbeat(0.0), 100.0, "the server")


def test_a_link_with_a_full_buffer_and_a_silent_peer_still_ends_by_the_silence() -> None:
    # The 15 s end while our output is blocked: the decision depends on what arrived, not on
    # whether our own frames could leave.
    link, fake = fake_link()
    fake.send_plan.extend([WANT_WRITE] * 1000)
    link.send(frame_bytes(ipv4_packet(100, SERVER_IP, CLIENT_IP)))
    link.flush()
    assert link.queued > 0
    with pytest.raises(LinkClosed, match="nothing has arrived"):
        receive_frames(link, Heartbeat(0.0), DEAD_AFTER, "the server")


def test_discard_queued_empties_the_kernel_queue_and_counts() -> None:
    tun = FakeTun(ipv4_packet(100, CLIENT_IP, SERVER_IP) for _ in range(7))
    assert discard_queued(tun) == 7
    assert not tun.queue
    assert discard_queued(tun) == 0  # nothing left is not an error


def test_discard_queued_stops_at_its_limit_so_that_a_flood_cannot_keep_the_caller() -> None:
    tun = FakeTun(ipv4_packet(100, CLIENT_IP, SERVER_IP) for _ in range(MAX_DISCARD + 5))
    assert discard_queued(tun) == MAX_DISCARD
    assert len(tun.queue) == 5  # the rest is for the next call, or for the loop
