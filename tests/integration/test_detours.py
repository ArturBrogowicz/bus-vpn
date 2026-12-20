"""R5, R7, D02: no detours. The tunnel is for the client's traffic to the private LAN and to the
server's tunnel address, and for nothing else. What would take another way through the server is
stopped by the firewall of deploy/server-net.sh (the nftables table `busvpn`), which is the kernel's
part of README.md, "Gdzie zapadają decyzje o zaufaniu".

Every attempt is made twice. First with the firewall, where it must fail for the reason of one
named rule, whose counter rises by exactly the packets that were sent, while no other counter
moves, and where the target is not reached. Then without it (`server-net.sh down`, and forwarding
switched on by hand), where the same attempt must work: that is the proof that the attempt itself
is sound, so that its failure before was the firewall's doing and not a typing mistake.
"""

import signal
import time

from .harness import (
    LAN_GATEWAY,
    LAN_HOST,
    PAGE_MARKER,
    PORT,
    RULE_FORWARD_DROP,
    RULE_SERVER_DROP,
    RULE_TUNNEL_ADDRESS,
    SERVER_WAN,
    SESSION_ENDED,
    TUNNEL_CLIENT,
    TUNNEL_SERVER,
    Lab,
)
from .test_access import REQUEST, URL
from .tools import session_counters
from .wire import echo_requests

CURL_TIMEOUT = 28
PINGS = 3
WAN_ROUTER = "203.0.113.1"  # the router's address on the server's side of the WAN


def firewall_off(lab: Lab) -> None:
    """The control: no rules of ours, and forwarding on, as a server that has not been set up."""
    lab.gateway("down")
    lab.run("server", "/usr/sbin/sysctl", "-qw", "net.ipv4.ip_forward=1")


def test_the_wan_cannot_reach_the_private_networks_through_the_server(lab: Lab) -> None:
    """R5, D02. The WAN router has routes towards 10.10.20.2, 10.10.10.2 and 10.10.10.1 through the
    server. With the firewall nothing answers: the LAN host and the client's tunnel address are
    stopped by the last rule of the forward chain, the server's tunnel address by its own rule,
    each counting three packets and no other rule counting any. Without it the LAN host and the
    server answer, and the packet to the client's address gets as far as tun0 of the server,
    where the packet rules of the program drop it (second line of defence)."""
    server = lab.server()
    lab.gateway()
    client = lab.client()
    for network in ("10.10.20.0/24", "10.10.10.0/24"):
        lab.run("wan", "ip", "route", "add", network, "via", SERVER_WAN)
    capture = lab.capture("server", "tun0")
    targets = [
        (LAN_HOST, RULE_FORWARD_DROP),
        (TUNNEL_CLIENT, RULE_FORWARD_DROP),
        (TUNNEL_SERVER, RULE_TUNNEL_ADDRESS),
    ]

    for target, rule in targets:
        before = lab.firewall_counters()
        answers = lab.ping("wan", target, count=PINGS, wait=0.5)
        assert answers.received == 0, f"{target} answers the WAN:\n{answers.output}"
        assert lab.counted(before) == {rule: PINGS}, f"{target}: the wrong rule, or none, counted"

    # The control: the same pings work when nothing filters. Packets to the client's address
    # reach tun0 of the server, which is what the firewall had kept out.
    firewall_off(lab)
    started = time.time()
    for target, _ in targets:
        answers = lab.ping("wan", target, count=PINGS, wait=0.5)
        assert answers.received == (0 if target == TUNNEL_CLIENT else PINGS), answers.output
    assert client.stop(signal.SIGINT) == 0
    server.wait_for(SESSION_ENDED, timeout=5)
    pcap = capture.stop()
    assert echo_requests(pcap, WAN_ROUTER, TUNNEL_CLIENT) == PINGS
    assert pcap.count(f"ip.src=={WAN_ROUTER} && frame.time_epoch<{started}") == 0, (
        "a packet from the WAN reached tun0 of the server while the firewall was on"
    )
    # The program's own rule: the source is neither the server nor the LAN, so it is not sent on.
    to_client = session_counters(server)[0]
    assert to_client.dropped.get("bad source") == PINGS, to_client


def test_the_lan_cannot_open_a_connection_to_the_client(lab: Lab) -> None:
    """R5, D02. Only replies go from the LAN to the client. A ping and a TCP connection that the
    LAN host starts to the client's tunnel address are dropped by the last rule of the forward
    chain, while the client's own request to the LAN host, and its replies, pass the first two
    rules. Without the firewall both attempts reach the client."""
    server = lab.server()
    lab.gateway()
    lab.web_server()
    client = lab.client()
    private = lab.web_server("client", TUNNEL_CLIENT, 7777, "a service on the client")
    address = f"http://{TUNNEL_CLIENT}:7777/"

    before = lab.firewall_counters()
    assert lab.ping("lan", TUNNEL_CLIENT, count=PINGS, wait=0.5).received == 0
    assert lab.counted(before) == {RULE_FORWARD_DROP: PINGS}
    before = lab.firewall_counters()
    attempt = lab.fetch("lan", address)
    assert attempt.returncode == CURL_TIMEOUT, f"{attempt.returncode}: {attempt.stderr}"
    counted = lab.counted(before)
    assert set(counted) == {RULE_FORWARD_DROP}, counted  # the SYN, and its repeats
    assert not REQUEST.search(private.log), private.log

    # Allowed in the other direction, with the same pair of addresses: the control for "dropped
    # because of the direction", and not because the LAN host cannot be reached at all.
    before = lab.firewall_counters()
    assert PAGE_MARKER in lab.fetch("client", URL).stdout
    assert RULE_FORWARD_DROP not in lab.counted(before)

    firewall_off(lab)
    assert lab.ping("lan", TUNNEL_CLIENT, count=PINGS, wait=0.5).received == PINGS
    allowed = lab.fetch("lan", address)
    assert allowed.returncode == 0 and PAGE_MARKER in allowed.stdout, allowed.stderr
    assert REQUEST.findall(private.log) == [LAN_HOST], private.log
    assert client.stop(signal.SIGINT) == 0
    assert server.alive


def test_the_server_answers_ping_through_the_tunnel_and_nothing_else(lab: Lab) -> None:
    """R5, D02. From the client, port 8443 (the VPN's own port) and another TCP port on 10.10.10.1,
    and the VPN's port on the server's address in the LAN (10.10.20.1, which the packet rules
    allow because it lies in the LAN), time out: the input chain drops everything that arrives
    through tun0 except ping and replies, and the rule "tunnel: everything else to the server"
    counts it. Ping to the same addresses is answered, the neighbour that proves that they are
    reachable. Without the firewall every port accepts the connection."""
    server = lab.server()
    lab.gateway()
    client = lab.client()
    other = lab.web_server("server", TUNNEL_SERVER, 9999, "a service on the server")
    services = {
        (TUNNEL_SERVER, PORT): "the VPN's own port, on the tunnel address",
        (TUNNEL_SERVER, 9999): "another service, on the tunnel address",
        (LAN_GATEWAY, PORT): "the VPN's own port, on the server's LAN address",
    }

    for address in (TUNNEL_SERVER, LAN_GATEWAY):
        assert lab.ping("client", address, count=PINGS, wait=0.5).received == PINGS
    for (address, port), what in services.items():
        before = lab.firewall_counters()
        outcome = lab.probe("client", address, port)
        assert outcome == "timeout", f"{what} ({address}:{port}): {outcome}"  # dropped, not refused
        counted = lab.counted(before)
        assert set(counted) == {RULE_SERVER_DROP}, f"{what}: {counted}"
    assert not REQUEST.search(other.log), other.log

    firewall_off(lab)
    for (address, port), what in services.items():
        assert lab.probe("client", address, port) == "connected", what
    assert PAGE_MARKER in lab.fetch("client", f"http://{TUNNEL_SERVER}:9999/").stdout
    assert client.stop(signal.SIGINT) == 0
    assert server.alive
