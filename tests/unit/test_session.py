"""Unit tests of busvpn.session: what is sent, what is accepted, what is counted and logged.

The rules themselves are tested in test_packets.py. Here the question is whether the session
applies them in the right direction, turns the result into frames or counters, and keeps its
state to itself (D03: state per session object).
"""

import logging
import struct
from ipaddress import IPv4Address, IPv4Network

import pytest
from hypothesis import given
from hypothesis import strategies as st

from busvpn.framing import FrameDecoder, FrameType, encode
from busvpn.packets import Drop, PacketRule
from busvpn.session import DEAD_AFTER, KEEPALIVE_INTERVAL, Heartbeat, Session, Traffic

CLIENT = "10.10.10.2"
SERVER = "10.10.10.1"
LAN = IPv4Network("10.10.20.0/24")
TUNNEL = IPv4Network("10.10.10.0/24")
MTU = 1400


def ipv4_packet(source: str, destination: str, payload: int = 64) -> bytes:
    header = struct.pack(
        "!BBHHHBBH4s4s",
        0x45,
        0,
        20 + payload,
        0,
        0,
        64,
        1,
        0,
        IPv4Address(source).packed,
        IPv4Address(destination).packed,
    )
    return header + bytes(payload)


def host(address: str) -> IPv4Network:
    return IPv4Network(f"{address}/32")


def server_session(peer: str = "client1") -> Session:
    """As the server sees a client that was assigned 10.10.10.2."""
    outbound = PacketRule((LAN, host(SERVER)), (host(CLIENT),), MTU)
    inbound = PacketRule((host(CLIENT),), (LAN, host(SERVER)), MTU)
    return Session(peer, outbound, inbound, now=0.0)


def client_session(peer: str = "vpn.bus.lab") -> Session:
    outbound = PacketRule((host(CLIENT),), (LAN, TUNNEL), MTU)
    inbound = PacketRule((LAN, TUNNEL), (host(CLIENT),), MTU)
    return Session(peer, outbound, inbound, now=0.0)


# --- wrap: from the TUN device to the peer ---


def test_wrap_turns_an_allowed_packet_into_a_data_frame() -> None:
    session = server_session()
    packet = ipv4_packet("10.10.20.2", CLIENT)
    frame = session.wrap(packet)
    assert frame is not None
    assert FrameDecoder().feed(frame) == [(FrameType.DATA, packet)]


def test_wrap_drops_a_packet_the_outbound_rule_refuses() -> None:
    session = server_session()
    assert session.wrap(ipv4_packet("10.10.30.5", CLIENT)) is None  # not from the LAN
    assert session.wrap(ipv4_packet("10.10.20.2", "10.10.10.3")) is None  # not for this client
    assert session.counters.outbound.dropped == {Drop.BAD_SOURCE: 1, Drop.BAD_DESTINATION: 1}
    assert session.counters.outbound.packets == 0


def test_wrap_drops_what_the_kernel_sends_to_tun_on_its_own() -> None:
    # D29: an IPv6 router solicitation appears on tun0 as soon as the interface is up.
    session = client_session()
    solicitation = struct.pack("!IHBB16s16s", 6 << 28, 8, 58, 255, bytes(16), bytes(16)) + bytes(8)
    assert session.wrap(solicitation) is None
    assert session.counters.outbound.dropped == {Drop.NOT_IPV4: 1}


# --- accept: from the peer to the TUN device ---


def test_accept_allows_a_packet_from_the_assigned_address() -> None:
    session = server_session()
    assert session.accept(ipv4_packet(CLIENT, "10.10.20.2")) is True
    assert session.accept(ipv4_packet(CLIENT, SERVER)) is True


def test_accept_refuses_a_spoofed_source_and_counts_it() -> None:
    # Without this one client could pose as another, or as the server.
    session = server_session()
    for spoofed in ("10.10.10.3", SERVER, "10.10.20.2", "8.8.8.8"):
        assert session.accept(ipv4_packet(spoofed, "10.10.20.2")) is False, spoofed
    assert session.counters.inbound.dropped == {Drop.BAD_SOURCE: 4}
    assert session.counters.inbound.packets == 0


def test_accept_refuses_a_destination_the_client_may_not_reach() -> None:
    session = server_session()
    for destination in ("10.10.30.5", "192.168.56.10", "10.10.10.3", "127.0.0.1"):
        assert session.accept(ipv4_packet(CLIENT, destination)) is False, destination
    assert session.counters.inbound.dropped == {Drop.BAD_DESTINATION: 4}


@pytest.mark.parametrize(
    ("payload", "reason"),
    [
        (b"", Drop.MALFORMED),
        (b"E\x00", Drop.MALFORMED),  # two bytes: the kernel would take it, then fail on it
        (ipv4_packet(CLIENT, "10.10.20.2") + b"\x00", Drop.MALFORMED),
        (ipv4_packet(CLIENT, "10.10.20.2", payload=MTU), Drop.TOO_LARGE),
        (b"\x60" + bytes(39), Drop.NOT_IPV4),
    ],
)
def test_accept_refuses_a_payload_that_is_no_usable_packet_and_names_why(
    payload: bytes, reason: Drop
) -> None:
    session = server_session()
    assert session.accept(payload) is False
    assert session.counters.inbound.dropped == {reason: 1}


def test_accept_checks_with_the_inbound_rule_and_wrap_with_the_outbound_rule() -> None:
    # The same packet is fine in one direction and spoofed in the other.
    session = server_session()
    from_lan = ipv4_packet("10.10.20.2", CLIENT)
    assert session.wrap(from_lan) is not None
    assert session.accept(from_lan) is False


# --- counters ---


def test_counters_start_at_zero() -> None:
    counters = server_session().counters
    for traffic in (counters.inbound, counters.outbound):
        assert (traffic.packets, traffic.byte_count, dict(traffic.dropped)) == (0, 0, {})


def test_counters_count_packets_and_ip_bytes_per_direction() -> None:
    session = server_session()
    for _ in range(3):
        session.wrap(ipv4_packet("10.10.20.2", CLIENT, payload=100))  # 120 bytes each
    session.accept(ipv4_packet(CLIENT, SERVER, payload=980))  # 1000 bytes
    out, inbound = session.counters.outbound, session.counters.inbound
    assert (out.packets, out.byte_count) == (3, 360)  # the 3 bytes of frame header do not count
    assert (inbound.packets, inbound.byte_count) == (1, 1000)


def test_drops_are_counted_by_reason_and_direction() -> None:
    session = client_session()
    for _ in range(12):
        session.accept(b"\x60" + bytes(39))
    session.accept(b"")
    session.wrap(ipv4_packet("10.10.10.9", "10.10.20.2"))
    assert session.counters.inbound.dropped == {Drop.NOT_IPV4: 12, Drop.MALFORMED: 1}
    assert session.counters.outbound.dropped == {Drop.BAD_SOURCE: 1}
    # What the status output prints: "12 dropped: not IPv4".
    assert f"{session.counters.inbound.dropped[Drop.NOT_IPV4]} dropped: {Drop.NOT_IPV4}" == (
        "12 dropped: not IPv4"
    )


def test_a_drop_does_not_count_as_a_passed_packet_and_a_pass_not_as_a_drop() -> None:
    session = server_session()
    session.accept(ipv4_packet(CLIENT, SERVER))
    session.accept(ipv4_packet("8.8.8.8", SERVER))
    assert session.counters.inbound.packets == 1
    assert sum(session.counters.inbound.dropped.values()) == 1


def test_two_sessions_do_not_share_their_counters() -> None:
    first, second = server_session("client1"), server_session("client2")
    first.accept(ipv4_packet("8.8.8.8", SERVER))
    first.wrap(ipv4_packet("10.10.20.2", CLIENT))
    assert second.counters.inbound.dropped == {}
    assert second.counters.outbound.packets == 0
    assert first.counters is not second.counters


def test_the_session_knows_its_peer() -> None:
    assert server_session("client1").peer == "client1"


# --- both ends together, as the event loop will use them ---


def test_a_packet_travels_from_the_client_to_the_server_and_the_reply_back() -> None:
    client, server = client_session(), server_session()
    to_server, to_client = FrameDecoder(), FrameDecoder()

    request = ipv4_packet(CLIENT, "10.10.20.2")
    frame = client.wrap(request)
    assert frame is not None
    [(kind, payload)] = to_server.feed(frame)
    assert kind is FrameType.DATA and payload == request
    assert server.accept(payload) is True

    reply = ipv4_packet("10.10.20.2", CLIENT)
    frame = server.wrap(reply)
    assert frame is not None
    [(kind, payload)] = to_client.feed(frame)
    assert kind is FrameType.DATA and payload == reply
    assert client.accept(payload) is True


def test_a_frame_with_a_spoofed_packet_is_valid_for_the_framing_and_refused_by_the_session() -> (
    None
):
    # A hostile client does not have to use our wrap(). The frame layer knows nothing about
    # addresses, so the server's rule alone has to stop this.
    server = server_session()
    spoofed = ipv4_packet("10.10.10.3", "10.10.20.2")
    [(kind, payload)] = FrameDecoder().feed(encode(FrameType.DATA, spoofed))
    assert kind is FrameType.DATA
    assert server.accept(payload) is False
    assert server.counters.inbound.dropped == {Drop.BAD_SOURCE: 1}


# --- the kernel refuses a packet that the rules allowed ---


def test_a_packet_the_kernel_refuses_is_moved_from_passed_to_dropped() -> None:
    session = server_session()
    session.accept(ipv4_packet(CLIENT, SERVER, payload=80))  # 100 bytes, delivered
    refused = ipv4_packet(CLIENT, SERVER, payload=980)  # 1000 bytes
    assert session.accept(refused) is True  # the rules cannot know what the kernel will say
    session.refused_by_kernel(len(refused))
    inbound = session.counters.inbound
    assert (inbound.packets, inbound.byte_count) == (1, 100)  # only what reached the kernel
    assert inbound.dropped == {Drop.KERNEL_REFUSED: 1}
    assert session.counters.outbound == Traffic()  # the other direction is not touched


def test_every_packet_ends_up_counted_exactly_once_whatever_the_kernel_says() -> None:
    session = server_session()
    for kernel_accepts in (True, False, True, True, False):
        packet = ipv4_packet(CLIENT, SERVER, payload=30)
        assert session.accept(packet)
        if not kernel_accepts:
            session.refused_by_kernel(len(packet))
    session.accept(b"")  # refused by the rules, never reaches the kernel
    inbound = session.counters.inbound
    assert inbound.packets == 3
    assert inbound.dropped == {Drop.KERNEL_REFUSED: 2, Drop.MALFORMED: 1}
    assert inbound.packets + sum(inbound.dropped.values()) == 6


def test_a_kernel_refusal_is_logged_like_any_other_drop(caplog: pytest.LogCaptureFixture) -> None:
    session = server_session("client1")
    with caplog.at_level(logging.DEBUG, logger="busvpn.session"):
        for _ in range(2):
            packet = ipv4_packet(CLIENT, SERVER)
            session.accept(packet)
            session.refused_by_kernel(len(packet))
    assert [r.levelname for r in caplog.records] == ["WARNING", "DEBUG"]
    assert "refused by the kernel (1 of this kind so far)" in caplog.records[0].getMessage()


# --- log lines ---


def test_the_first_drop_of_a_kind_is_a_warning_and_the_next_ones_only_debug(
    caplog: pytest.LogCaptureFixture,
) -> None:
    session = server_session("client1")
    with caplog.at_level(logging.DEBUG, logger="busvpn.session"):
        for _ in range(3):
            session.accept(ipv4_packet("8.8.8.8", SERVER))
        session.accept(b"")  # another reason: a warning again
    assert [r.levelname for r in caplog.records] == ["WARNING", "DEBUG", "DEBUG", "WARNING"]
    messages = [r.getMessage() for r in caplog.records]
    assert "bad source (1 of this kind so far)" in messages[0]
    assert "bad source (3 of this kind so far)" in messages[2]
    assert "malformed (1 of this kind so far)" in messages[3]
    assert "'client1'" in messages[0] and "inbound" in messages[0] and "84 bytes" in messages[0]


def test_each_direction_warns_for_its_own_first_drop(caplog: pytest.LogCaptureFixture) -> None:
    session = server_session()
    with caplog.at_level(logging.DEBUG, logger="busvpn.session"):
        session.accept(b"")
        session.wrap(b"")
    assert [(r.levelname, "inbound" in r.getMessage()) for r in caplog.records] == [
        ("WARNING", True),
        ("WARNING", False),
    ]


def test_the_log_never_contains_packet_contents(caplog: pytest.LogCaptureFixture) -> None:
    session = server_session()
    secret = b"SECRET-PAYLOAD-" * 3
    with caplog.at_level(logging.DEBUG, logger="busvpn.session"):
        session.accept(ipv4_packet("8.8.8.8", SERVER)[:20] + secret)
        session.accept(secret)
    assert "SECRET" not in caplog.text
    assert "8.8.8.8" not in caplog.text


def test_a_peer_name_with_control_characters_cannot_forge_a_log_line(
    caplog: pytest.LogCaptureFixture,
) -> None:
    session = server_session("evil\nWARNING busvpn: admin logged in")
    with caplog.at_level(logging.DEBUG, logger="busvpn.session"):
        session.accept(b"")
    assert len(caplog.text.splitlines()) == 1
    assert "evil\\nWARNING" in caplog.text


# --- properties ---


@given(packet=st.binary(max_size=1600))
def test_arbitrary_bytes_from_either_side_never_raise_and_are_always_counted(
    packet: bytes,
) -> None:
    session = server_session()
    frame = session.wrap(packet)
    accepted = session.accept(packet)
    out, inbound = session.counters.outbound, session.counters.inbound
    assert out.packets + sum(out.dropped.values()) == 1
    assert inbound.packets + sum(inbound.dropped.values()) == 1
    assert (frame is not None) == (out.packets == 1)
    assert accepted == (inbound.packets == 1)


@given(
    payload=st.integers(0, MTU - 20 + 50), source=st.sampled_from([CLIENT, SERVER, "10.10.20.2"])
)
def test_every_frame_wrap_produces_is_one_the_decoder_accepts(payload: int, source: str) -> None:
    # wrap() must never hand the encoder something it refuses (that would be a crash in the loop).
    session = server_session()
    packet = ipv4_packet(source, CLIENT, payload)
    frame = session.wrap(packet)
    if frame is not None:
        assert FrameDecoder().feed(frame) == [(FrameType.DATA, packet)]


def test_the_summary_names_the_directions_with_the_words_it_is_given_and_each_drop_reason() -> None:
    session = server_session()
    session.accept(ipv4_packet("8.8.8.8", SERVER))
    session.accept(ipv4_packet(CLIENT, SERVER))
    # The duration comes last, after a "; ": tests/integration/tools.py reads the text of the last
    # direction up to the next ";", and a duration glued to it would become part of a reason.
    assert session.summary("to client", "from client", now=5.0) == (
        "to client: 0 packets, 0 bytes, dropped: none; "
        "from client: 1 packets, 84 bytes, dropped: bad source: 1; "
        "lasted 5 s"
    )
    assert session.summary("to server", "from server", now=5.0).startswith("to server: 0 packets")


@pytest.mark.parametrize(
    ("seconds", "said"),
    [
        (0.4, "0 s"),
        (45.0, "45 s"),
        (59.6, "1 min 00 s"),  # rounds up to the minute, not to "60 s"
        (754.4, "12 min 34 s"),
        (3723.0, "1 h 02 min 03 s"),
        (90000.0, "25 h 00 min 00 s"),  # no days: a VPN session of a day is unusual enough
    ],
)
def test_the_summary_ends_with_the_time_since_the_login_not_since_the_start_of_the_clock(
    seconds: float, said: str
) -> None:
    # The login happens at 1000 s of the monotonic clock, which starts at boot: only the
    # difference means anything.
    session = Session("client1", PacketRule((), (), MTU), PacketRule((), (), MTU), now=1000.0)
    summary = session.summary("to client", "from client", now=1000.0 + seconds)
    assert summary.endswith(f"; lasted {said}"), summary


# --- Heartbeat: when a KEEPALIVE is due and when the peer has been silent too long ---
#
# No test here sleeps: the time is a number that the test passes in.


def test_the_two_times_are_the_decided_ones() -> None:
    # A keepalive every 5 s, and three of them may be lost before the peer counts as dead.
    assert (KEEPALIVE_INTERVAL, DEAD_AFTER) == (5.0, 15.0)


def test_a_keepalive_is_due_after_the_interval_without_a_frame_sent_and_not_before() -> None:
    beat = Heartbeat(now=100.0)
    assert not beat.keepalive_due(100.0, queued=0)
    assert not beat.keepalive_due(104.99, queued=0)
    assert beat.keepalive_due(105.0, queued=0)
    assert beat.keepalive_due(500.0, queued=0)  # stays due until a frame has been sent


def test_any_frame_sent_restarts_the_interval_and_a_frame_received_does_not() -> None:
    beat = Heartbeat(0.0)
    beat.frame_received(4.0)
    assert beat.keepalive_due(5.0, queued=0)  # the peer's frames say nothing about ours
    beat.frame_sent(4.0)  # a DATA frame, say
    assert not beat.keepalive_due(8.99, queued=0)
    assert beat.keepalive_due(9.0, queued=0)


def test_no_keepalive_is_due_while_output_is_queued_however_long_nothing_was_sent() -> None:
    # A peer that does not read must not make the buffer grow by one frame every 5 s.
    beat = Heartbeat(0.0)
    assert beat.keepalive_due(1000.0, queued=0)
    assert not beat.keepalive_due(1000.0, queued=1)


def test_the_peer_is_silent_after_the_dead_time_without_a_frame_received_and_not_before() -> None:
    beat = Heartbeat(now=100.0)
    assert not beat.peer_silent(100.0)
    assert not beat.peer_silent(114.99)
    assert beat.peer_silent(115.0)
    assert beat.silence(120.0) == 20.0


def test_any_frame_received_restarts_the_silence_and_a_frame_sent_does_not() -> None:
    beat = Heartbeat(0.0)
    beat.frame_sent(14.0)  # we keep talking to a peer that never answers
    assert beat.peer_silent(15.0)
    beat.frame_received(14.0)
    assert not beat.peer_silent(28.99)
    assert beat.peer_silent(29.0)


def test_the_session_starts_its_heartbeat_at_the_time_of_the_login() -> None:
    session = Session("peer", PacketRule((), (), MTU), PacketRule((), (), MTU), now=50.0)
    assert not session.heartbeat.keepalive_due(54.9, queued=0)
    assert session.heartbeat.keepalive_due(55.0, queued=0)
    assert not session.heartbeat.peer_silent(64.9)
    assert session.heartbeat.peer_silent(65.0)


def test_seconds_to_next_names_the_nearest_of_the_two_moments() -> None:
    beat = Heartbeat(0.0)
    assert beat.seconds_to_next(0.0, queued=0) == 5.0  # the keepalive comes first
    assert beat.seconds_to_next(3.0, queued=0) == 2.0
    beat.frame_sent(10.0)
    beat.frame_received(10.0)
    assert beat.seconds_to_next(12.0, queued=0) == 3.0
    beat.frame_received(11.0)  # the silence is measured from here, the keepalive from 10 s
    assert beat.seconds_to_next(12.0, queued=0) == 3.0


def test_seconds_to_next_while_output_is_queued_waits_for_the_silence_only() -> None:
    # The keepalive is not due while output is queued, so it is no reason to wake up: the loop
    # wakes up when the socket takes data. A wait of 0 here would be a busy loop.
    beat = Heartbeat(0.0)
    assert beat.seconds_to_next(10.0, queued=1) == 5.0  # until the silence is over
    assert beat.seconds_to_next(14.0, queued=1) == 1.0
    assert beat.seconds_to_next(14.0, queued=0) == 0.0  # the keepalive is long due


def test_seconds_to_next_is_never_negative_when_a_moment_has_passed() -> None:
    beat = Heartbeat(0.0)
    assert beat.seconds_to_next(50.0, queued=0) == 0.0
    assert beat.seconds_to_next(50.0, queued=1) == 0.0


@given(
    sent=st.floats(0, 100),
    received=st.floats(0, 100),
    after=st.floats(0, 100),
    queued=st.integers(0, 3),
)
def test_seconds_to_next_is_exactly_the_time_until_something_is_due(
    sent: float, received: float, after: float, queued: int
) -> None:
    beat = Heartbeat(0.0)
    beat.frame_sent(sent)
    beat.frame_received(received)
    now = max(sent, received) + after

    def something_is_due(at: float) -> bool:
        return beat.keepalive_due(at, queued) or beat.peer_silent(at)

    wait = beat.seconds_to_next(now, queued)
    assert wait >= 0.0
    assert something_is_due(now + wait + 1e-6)  # nothing is missed ...
    if wait > 1e-6:
        assert not something_is_due(now + wait - 1e-6)  # ... and the loop is not woken early


# The two heartbeats of one tunnel, driven the way the loops drive them: sleep for
# seconds_to_next(), then send a KEEPALIVE if one is due, or end the session if the peer has been
# silent. Time jumps from one wake-up to the next, so ten minutes cost no time.


class SimulatedPeer:
    def __init__(self, name: str) -> None:
        self.name = name
        self.beat = Heartbeat(0.0)
        self.wake_at = self.beat.seconds_to_next(0.0, 0)
        self.wakeups = 0
        self.keepalives = 0
        self.dead_at: float | None = None


def run_two_peers(until: float, cut_at: float | None = None) -> tuple[SimulatedPeer, SimulatedPeer]:
    """Both ends idle. Frames arrive at once, unless the network was cut at `cut_at`."""
    a, b = SimulatedPeer("a"), SimulatedPeer("b")
    while True:
        alive = [peer for peer in (a, b) if peer.dead_at is None]
        if not alive:
            break
        peer = min(alive, key=lambda p: p.wake_at)
        now = peer.wake_at
        if now > until:
            break
        other = b if peer is a else a
        peer.wakeups += 1
        if peer.beat.peer_silent(now):  # the loop has read and found nothing
            peer.dead_at = now
            continue
        if peer.beat.keepalive_due(now, queued=0):
            peer.keepalives += 1
            peer.beat.frame_sent(now)
            if cut_at is None or now < cut_at:
                other.beat.frame_received(now)
        peer.wake_at = now + peer.beat.seconds_to_next(now, 0)
    return a, b


def test_an_idle_tunnel_lives_for_ten_minutes_with_one_keepalive_every_five_seconds() -> None:
    a, b = run_two_peers(until=600.0)
    assert a.dead_at is None and b.dead_at is None
    assert a.keepalives == b.keepalives == 120
    # One wake-up per keepalive, none for the silence: no busy loop between the moments.
    assert a.wakeups == b.wakeups == 120


@pytest.mark.parametrize("cut_at", [100.0, 101.3, 102.5, 103.9, 104.99])
def test_a_network_that_is_cut_ends_the_session_of_both_ends_10_to_15_seconds_later(
    cut_at: float,
) -> None:
    # The last keepalive before the cut arrived at most 5 s before it, and the silence lasts 15 s.
    a, b = run_two_peers(until=200.0, cut_at=cut_at)
    for peer in (a, b):
        assert peer.dead_at is not None, f"{peer.name} never noticed"
        assert 10.0 <= peer.dead_at - cut_at <= 15.0, peer.dead_at - cut_at
        assert peer.wakeups < 40  # the silence did not cost a wake-up per millisecond
