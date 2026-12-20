"""R6, R7, D02, D29, D30: "everything received from the network is untrusted, also after
authentication". A peer with a valid certificate (client1's, used through the product's own modules)
sends frames that the real client never would. The packet rules of the server must stop each one,
count it under its own reason, and the session must go on where the design says so.

Two kinds of proof are combined. The server's counters say what it decided, by reason. Captures say
what really happened: in vl-lan and on the WAN side of the server nothing of it appears, while an
allowed packet before and after the hostile ones (the positive control) does arrive and is
answered. The frames travel in order and the server handles them in order, so the reply to the
last control packet proves that all the hostile ones before it were handled.
"""

import re
import signal
from dataclasses import dataclass

import pytest

from .harness import (
    CLIENT_WAN,
    LAN_HOST,
    PORT,
    SERVER_WAN,
    SESSION_ENDED,
    TUNNEL_CLIENT,
    TUNNEL_SERVER,
    Lab,
)
from .tools import (
    PingResult,
    data_frame,
    echo_request,
    ipv6_packet,
    parse_ping,
    peer_result,
    raw_frame,
    read_echo,
    session_counters,
)
from .wire import echo_requests, foreign_traffic

# What the server counts them under (busvpn.packets.Drop).
BAD_SOURCE, BAD_DESTINATION = "bad source", "bad destination"
NOT_IPV4, MALFORMED, OPTIONS, TOO_LARGE = "not IPv4", "malformed", "IP options", "too large"
MTU = 1400


@dataclass(frozen=True)
class Hostile:
    """One frame that must not get through: its name (also the marker in its payload), the frame,
    and the reason that the server must count it under."""

    name: str
    frame: bytes
    reason: str


def _echo(source: str, destination: str, name: str, **kwargs: int | bytes) -> bytes:
    return data_frame(echo_request(source, destination, f"HOSTILE-{name}", **kwargs))  # type: ignore[arg-type]


def hostile_frames() -> list[Hostile]:
    mine, lan = TUNNEL_CLIENT, LAN_HOST
    valid = echo_request(mine, lan, "HOSTILE-short")
    # A loose source route through the WAN router: the destination field says "LAN", the option
    # says "and then 203.0.113.1" (D30).
    source_route = bytes([0x83, 7, 4]) + bytes([203, 0, 113, 1]) + b"\x01"
    return [
        # a source that is not the assigned address
        Hostile("src-lan", _echo(lan, lan, "src-lan"), BAD_SOURCE),
        Hostile("src-server", _echo(TUNNEL_SERVER, lan, "src-server"), BAD_SOURCE),
        Hostile("src-arbitrary", _echo("8.8.8.8", lan, "src-arbitrary"), BAD_SOURCE),
        # in the tunnel network, so that the firewall's own source test would pass it
        Hostile("src-neighbour", _echo("10.10.10.3", lan, "src-neighbour"), BAD_SOURCE),
        # a destination outside the LAN and the server's tunnel address
        Hostile("dst-wan", _echo(mine, "203.0.113.1", "dst-wan"), BAD_DESTINATION),
        Hostile("dst-server-wan", _echo(mine, SERVER_WAN, "dst-server-wan"), BAD_DESTINATION),
        Hostile("dst-loopback", _echo(mine, "127.0.0.1", "dst-loopback"), BAD_DESTINATION),
        Hostile("dst-broadcast", _echo(mine, "255.255.255.255", "dst-broadcast"), BAD_DESTINATION),
        Hostile("dst-multicast", _echo(mine, "224.0.0.1", "dst-multicast"), BAD_DESTINATION),
        Hostile("dst-tunnel-broadcast", _echo(mine, "10.10.10.255", "dst-tunnel"), BAD_DESTINATION),
        # not IPv4 (D29)
        Hostile("ipv6", data_frame(ipv6_packet("HOSTILE-ipv6")), NOT_IPV4),
        # too short, and a total length that is not the length
        Hostile("too-short", data_frame(valid[:20]), MALFORMED),
        Hostile("length-too-big", _echo(mine, lan, "length-big", total_length=100), MALFORMED),
        Hostile("length-too-small", _echo(mine, lan, "length-small", total_length=24), MALFORMED),
        # IP options (D30)
        Hostile("ip-options", _echo(mine, lan, "ip-options", options=source_route), OPTIONS),
        # larger than the MTU of the tunnel
        Hostile("too-large", _echo(mine, lan, "too-large", padding=MTU + 50), TOO_LARGE),
    ]


def set_up_forwarding(lab: Lab, firewall: bool) -> None:
    """The server forwards between tun0 and the LAN. With the firewall of deploy/server-net.sh,
    or, to test the packet rules of the program alone, with plain forwarding and nothing else."""
    if firewall:
        lab.gateway()
    else:
        lab.run("server", "/usr/sbin/sysctl", "-qw", "net.ipv4.ip_forward=1")


@pytest.mark.parametrize("firewall", [False, True], ids=["program-rules-only", "with-firewall"])
def test_a_logged_in_peer_cannot_send_what_the_packet_rules_forbid(
    lab: Lab, firewall: bool
) -> None:
    """R6, R7, D02, D29, D30. Sixteen hostile frames in six kinds, between an allowed packet
    before and one after. The server counts every one under its reason and no other, the session
    survives, both controls are answered, and nothing hostile arrives in vl-lan or leaves the
    server towards the WAN. Run twice: once with plain forwarding, so that the program's rules are
    the only barrier, and once with the firewall in addition."""
    server = lab.server()
    set_up_forwarding(lab, firewall)
    lan = lab.capture("lan", "eth0")
    wan = lab.capture("wan", "s0")  # the WAN side of the server: what leaves it, and the TLS stream

    hostile = hostile_frames()
    before = data_frame(echo_request(TUNNEL_CLIENT, LAN_HOST, "CONTROL-before"))
    after = data_frame(echo_request(TUNNEL_CLIENT, LAN_HOST, "CONTROL-after"))
    frames = [before, *(item.frame for item in hostile), after]
    # Wait for the answer to the last control packet: the frames are handled in order, so by then
    # the server has handled every hostile one, and an answer to one of them would be in the list.
    peer = lab.peer("hostile", frames=[frame.hex() for frame in frames], until="CONTROL-after")
    result = peer_result(peer)
    assert peer.wait_exit(timeout=15) == 0, peer.failure_text("the peer failed")

    # What really happened comes first, as the stronger evidence. The controls are in the LAN
    # (request and reply each), the hostile packets are not, and the WAN side of the server
    # carries the TLS stream and nothing else.
    lan_pcap, wan_pcap = lan.stop(), wan.stop()
    for control in ("CONTROL-before", "CONTROL-after"):
        assert lan_pcap.count(f'frame contains "{control}"') == 2, f"{control} did not cross"
    leaked = lan_pcap.rows('frame contains "HOSTILE-"', "frame.number", "ip.src", "ip.dst")
    assert leaked == [], f"hostile packets arrived in the LAN: {leaked}"
    assert wan_pcap.count('frame contains "HOSTILE-"') == 0, "a hostile packet is on the WAN"
    assert foreign_traffic(wan_pcap, CLIENT_WAN, SERVER_WAN, PORT) == []

    # The session survived: both controls were answered, from the LAN host, in order, and
    # nothing else came back.
    assert (result["welcome"], result["end"], result["close"]) == (
        True,
        "expected frames received",
        None,
    )
    replies = [read_echo(bytes.fromhex(payload)) for payload in result["data"]]
    assert replies == [
        (LAN_HOST, TUNNEL_CLIENT, 0, "CONTROL-before"),
        (LAN_HOST, TUNNEL_CLIENT, 0, "CONTROL-after"),
    ], replies

    # What the server decided: every hostile frame under exactly its own reason.
    server.wait_for(SESSION_ENDED, timeout=5)
    from_client = session_counters(server)[1]
    expected: dict[str, int] = {}
    for item in hostile:
        expected[item.reason] = expected.get(item.reason, 0) + 1
    assert dict(from_client.dropped) == expected, f"counted: {from_client.dropped}"
    assert from_client.packets == 2, from_client  # the two controls and nothing else

    assert server.alive


# Frames that break the protocol. Unlike a packet that the rules drop, they end the session: a
# stream with a bad length cannot be resynchronised (busvpn.framing).
VIOLATIONS = [
    ("data-too-short", raw_frame(1, b"\x45" + bytes(18)), r"DATA frame with 19 payload bytes"),
    ("data-too-long", raw_frame(1, bytes(1501)), r"DATA frame with 1501 payload bytes"),
    ("unknown-type", raw_frame(9, b""), r"unknown frame type 9"),
    ("welcome-after-login", raw_frame(2, bytes(12)), r"WELCOME frame after login"),
    ("close-with-unknown-reason", raw_frame(4, b"\x63"), r"CLOSE frame with unknown reason 99"),
]


def test_a_frame_that_breaks_the_protocol_ends_that_session_and_only_that_one(lab: Lab) -> None:
    """R6, D03. After the login, each of these frames ends the session with CLOSE "protocol
    error" and the reason in the log of the server: a DATA frame that is too short or too long, an
    unknown type, a WELCOME frame, a CLOSE with a reason that does not exist. The server goes on
    through all of them and serves a good client at the end. T17 repeats this with random bytes."""
    server = lab.server()
    for name, frame, why in VIOLATIONS:
        mark = len(server.log)
        peer = lab.peer("hostile", frames=[frame.hex()], expect=1)
        result = peer_result(peer)
        assert (result["end"], result["close"]) == ("close", "PROTOCOL_ERROR"), (name, result)
        server.wait_for(rf"session of 'client1' ended: protocol violation: {why}", timeout=5)
        assert server.alive, name
        assert re.search(r"session started", server.log[mark:]), name  # it did log in first
    # The first violation did not lock the server: it still serves a real client.
    client = lab.client()
    assert lab.ping("client", TUNNEL_SERVER, count=3).received == 3
    assert client.stop(signal.SIGINT) == 0
    assert server.log.count("session started") == len(VIOLATIONS) + 1


def test_a_foreign_source_from_the_real_client_is_dropped_and_counted_by_the_client(
    lab: Lab,
) -> None:
    """R6, R7. A program on the client's machine that forces a packet with another source address
    into tun0 (ping -I with the client's WAN address) gets nothing: the client drops and counts it
    ("bad source"), and it does not reach the server. The same ping with the tunnel address,
    before and after, is answered, and is the control."""
    server = lab.server()
    client = lab.client()
    tun = lab.capture("client", "tun0")
    server_tun = lab.capture("server", "tun0")

    def ping(*extra: str) -> PingResult:
        command = ["ping", *extra, "-c", "3", "-i", "0.2", "-W", "0.5", TUNNEL_SERVER]
        done = lab.run("client", *command, check=False)
        return parse_ping(done.stdout, f"ping in client ({done.returncode}): {done.stderr}")

    assert ping().received == 3
    forced = ping("-I", CLIENT_WAN)
    assert forced.received == 0, f"a packet with a foreign source was answered:\n{forced.output}"
    assert ping().received == 3

    tun_pcap, server_pcap = tun.stop(), server_tun.stop()
    # The foreign packets did enter tun0 of the client (so the client's rules were the ones
    # that stopped them), and did not reach the server.
    assert echo_requests(tun_pcap, CLIENT_WAN, TUNNEL_SERVER) == 3
    assert echo_requests(tun_pcap, TUNNEL_CLIENT, TUNNEL_SERVER) == 6
    assert echo_requests(server_pcap, CLIENT_WAN, TUNNEL_SERVER) == 0
    assert echo_requests(server_pcap, TUNNEL_CLIENT, TUNNEL_SERVER) == 6

    assert client.stop(signal.SIGINT) == 0
    server.wait_for(SESSION_ENDED, timeout=5)
    sent, _ = session_counters(client)
    assert sent.packets == 6, sent
    assert {r: n for r, n in sent.dropped.items() if r != NOT_IPV4} == {BAD_SOURCE: 3}, sent
    received_by_server = session_counters(server)[1]
    assert received_by_server.packets == 6 and not received_by_server.dropped, received_by_server
