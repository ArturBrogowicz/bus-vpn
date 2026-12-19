"""R3, R10 (and D15): what crosses the WAN is TLS 1.3 and nothing else, and the packets inside are
not readable there. The same ping is captured inside the tunnel (tun0 of the client) and outside it
(the WAN router). A marker in the payload must be seen on tun0 and not on the WAN."""

import time
from collections.abc import Callable

from .harness import CLIENT_WAN, PORT, SERVER_WAN, TUNNEL_SERVER, Lab
from .wire import (
    foreign_traffic,
    hello_versions,
    marker_frames,
    plaintext_handshake,
    server_hello_choice,
)

Property = Callable[[str, object], None]  # the fixture record_property

PINGS = 10
# The most that `ping -p` takes: 16 bytes, which it repeats through the payload.
MARKER = "BUSVPN-MARKER-01"
MARKER_HEX = MARKER.encode().hex()
# One echo request or reply, in bytes: IPv4 header 20, ICMP header 8, payload 56.
ECHO_PACKET = 84
# What it costs in the TLS stream: 3 bytes of frame header. (TLS adds its own on top.)
FRAME_HEADER = 3


def test_marker_is_seen_inside_the_tunnel_and_not_on_the_wan(
    lab: Lab, record_property: Property
) -> None:
    """R3, R10, D15. Only ClientHello and ServerHello are plaintext, TLS 1.3 was negotiated, the WAN
    carries one TCP connection to the server port and nothing else, the marker is on tun0 only."""
    server = lab.server()
    wan = lab.capture("wan", "c0")  # before the client, so that the handshake is in it
    client = lab.client()
    tun = lab.capture("client", "tun0")  # the device exists only after the login
    started = time.time()
    ping = lab.ping("client", TUNNEL_SERVER, count=PINGS, pattern=MARKER_HEX)
    assert ping.received == PINGS, f"packets lost:\n{ping.output}"
    tun_pcap, wan_pcap = tun.stop(), wan.stop()

    # The positive control comes first: the marker is on tun0, once for every request and every
    # reply. A tun0 capture that started too late or sits on the wrong device fails here.
    inside = marker_frames(tun_pcap, MARKER)
    assert inside == 2 * PINGS, f"marker on tun0 in {inside} frames, expected {2 * PINGS}"
    assert tun_pcap.count("icmp.type==8") == PINGS

    # The same traffic was on the WAN (this is what makes the zero below mean something) ...
    for sender in (CLIENT_WAN, SERVER_WAN):
        data = [
            int(length)
            for _, length in wan_pcap.rows(
                f"ip.src=={sender} && tcp.len>0 && frame.time_epoch>={started}", "ip.src", "tcp.len"
            )
        ]
        assert sum(data) >= PINGS * (ECHO_PACKET + FRAME_HEADER), (
            f"{sender} sent {sum(data)} bytes during the ping, the packets "
            f"({PINGS} x {ECHO_PACKET + FRAME_HEADER}) did not pass the WAN capture"
        )
    # ... and it is unreadable there.
    assert marker_frames(wan_pcap, MARKER) == 0, "the marker is readable on the WAN"

    # The WAN carries one TCP connection to the server and nothing else between the two.
    assert wan_pcap.count("tcp.flags.syn==1 && tcp.flags.ack==0") == 1, "capture missed the connect"
    ports = {port for (port,) in wan_pcap.rows(f"ip.src=={CLIENT_WAN} && tcp", "tcp.srcport")}
    assert len(ports) == 1, f"more than one TCP connection: {ports}"
    assert foreign_traffic(wan_pcap, CLIENT_WAN, SERVER_WAN, PORT) == []

    # In plaintext: ClientHello from the client, ServerHello from the server, nothing else, so no
    # certificate and no name of the client is visible.
    assert plaintext_handshake(wan_pcap) == [(CLIENT_WAN, 1), (SERVER_WAN, 2)]
    # TLS 1.3 only (D15): the client offers nothing else, the server chose it, both ends say so.
    assert hello_versions(wan_pcap, 1) == ["0x0304"], "ClientHello offers more than TLS 1.3"
    assert hello_versions(wan_pcap, 2) == ["0x0304"]
    assert "TLSv1.3" in server.log
    group, cipher = server_hello_choice(wan_pcap)
    record_property("key_exchange_group", group)
    record_property("cipher_suite", cipher)
    assert client.alive and server.alive


def test_the_marker_detector_sees_a_marker_outside_the_tunnel(lab: Lab) -> None:
    """R10, the control for the test above: the same capture and filter do find the marker when it
    is sent to the server's WAN address, which bypasses the tunnel. If this test fails, a zero on
    the WAN proves nothing."""
    wan = lab.capture("wan", "c0")
    ping = lab.ping("client", SERVER_WAN, count=PINGS, pattern=MARKER_HEX)
    assert ping.received == PINGS, f"packets lost:\n{ping.output}"
    wan_pcap = wan.stop()
    assert marker_frames(wan_pcap, MARKER) == 2 * PINGS
    # and the traffic check sees that this is not the TLS connection
    assert len(foreign_traffic(wan_pcap, CLIENT_WAN, SERVER_WAN, PORT)) == 2 * PINGS
