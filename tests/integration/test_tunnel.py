"""R1, R3, R6: a packet crosses the mutually authenticated TLS connection, in both directions.

This file is the example for the other integration tests: build the lab, prove the starting
condition, start the programs, act, then look at what the programs themselves counted.
"""

import signal

from .harness import SESSION_ENDED, TUNNEL_SERVER, Lab
from .tools import session_counters

PINGS = 10
# One echo packet: 20 bytes IPv4 header, 8 bytes ICMP header, 56 bytes payload (ping's default).
ECHO_PACKET = 84


def test_ping_crosses_the_tunnel_and_only_then(lab: Lab) -> None:
    """R1, R3, R6. Without the client the tunnel address does not answer; with it, nothing is lost,
    and the counters of both programs and of both tun0 devices account for every packet."""
    server = lab.server()

    # The guard against false success: the same ping, before the tunnel exists, must fail, and it
    # must fail because the packets leave through the WAN, not because the test is broken.
    route = lab.run("client", "ip", "-j", "route", "get", TUNNEL_SERVER).stdout
    assert '"dev":"eth0"' in route.replace(" ", ""), f"tunnel address is routed via {route}"
    reached_before = lab.link_stats("server", "tun0")["rx"]["packets"]
    before = lab.ping("client", TUNNEL_SERVER, count=3)
    assert before.received == 0, f"{TUNNEL_SERVER} answers without a tunnel:\n{before.output}"
    assert lab.link_stats("server", "tun0")["rx"]["packets"] == reached_before, (
        "packets reached the server's tun0 without a tunnel"
    )

    client = lab.client()
    after = lab.ping("client", TUNNEL_SERVER, count=PINGS)
    assert (after.sent, after.received) == (PINGS, PINGS), f"packets lost:\n{after.output}"

    # The kernel's view: the echo requests went into tun0 of the client and the replies came out
    # of it, and the other way round on the server. Other packets (IPv6) may add to the number.
    for node in ("client", "server"):
        stats = lab.link_stats(node, "tun0")
        assert stats["rx"]["packets"] >= PINGS, f"{node} tun0 received too little: {stats}"
        assert stats["tx"]["packets"] >= PINGS, f"{node} tun0 sent too little: {stats}"

    # The programs' view. The summary comes when a session ends: the client's when it stops, the
    # server's when its client has gone.
    assert client.stop(signal.SIGINT) == 0
    server.wait_for(SESSION_ENDED, timeout=5)
    for program in (client, server):
        sent, received = session_counters(program)
        for traffic in (sent, received):
            assert (traffic.packets, traffic.bytes) == (PINGS, PINGS * ECHO_PACKET), (
                f"{program.name}: {sent} / {received}"
            )
            # IPv6 from the kernel is dropped on purpose (D29); anything else would be a finding.
            assert set(traffic.dropped) <= {"not IPv4"}, f"{program.name}: {traffic.dropped}"
