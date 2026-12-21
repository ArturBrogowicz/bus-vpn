"""R5, T18 finding F14: the firewall of deploy/server-net.sh tracks connections for the tunnel and
for nothing else.

A rule with `ct state` switches connection tracking (conntrack) on for all IPv4 traffic of the
machine. Every connection of a flood from the WAN then takes a place in a table of 65536 for up to
120 s (a completed one stays as TIME_WAIT), and a full table drops new connections to the machine,
SSH and new VPN logins included. The script therefore takes everything but the tunnel out of
tracking (the chains `notrack_in` and `notrack_out`, before conntrack sees the packets), and refuses
to start next to another firewall that depends on tracking, which the untracked packets would not
match.

What is measured is the table of vl-server itself (/proc/net/nf_conntrack): one line per tracked
connection. The limit of the table cannot be lowered in the lab (it is read-only in a namespace, and
the real sysctl is not touched), so the table is not filled; having no entry is what keeps it from
filling.

Every claim has its control. The entries that a flood makes when the exemption is emptied
(`nft flush chain`, the rest of the table stays) show that the flood does make entries and that the
count can see them. The tunnel part is a real client, a real web server and the counters of the
rules. The other firewall is a table of nftables that drops everything that is not in a connection
that it has seen, with a stand-in for SSH behind it.
"""

import re
from typing import NamedTuple

from .harness import (
    LAN_GATEWAY,
    LAN_HOST,
    PAGE_MARKER,
    PORT,
    RULE_FORWARD_DROP,
    RULE_REPLIES,
    SERVER_WAN,
    TUNNEL_CLIENT,
    TUNNEL_SERVER,
    Lab,
)
from .test_access import REQUEST, URL
from .test_gateway_order import forwarding, rules_loaded, server_net
from .tools import peer_result

NFT = "/usr/sbin/nft"
# The names in deploy/server-net.sh. A rule with a counter is read by comment, these are chains.
EXEMPTION = ("notrack_in", "notrack_out")
RULE_OWN_REPLIES = "tunnel: replies to the server's own connections"

OTHER_PORT = 9000  # a service of the server that has nothing to do with the VPN
SSH_STAND_IN = 2222  # what the other firewall lets through, as the real one lets SSH through
CLIENT_SERVICE = 7777  # a service on the client, which the LAN host tries to reach
CURL_TIMEOUT = 28
WAN_ROUTER = "203.0.113.1"  # the router: where the floods from the WAN come from
FLOOD_RATE = 60  # per second and flood; three at once on two CPUs fall behind above ~100
FLOOD_SECONDS = 2
OPENED_AT_LEAST = FLOOD_RATE * FLOOD_SECONDS // 2  # a flood that did not run proves nothing

# Other firewalls. The first is the one that T18 asks about: policy drop, and what is let in is
# what belongs to a connection that conntrack has seen.
STATEFUL = f"""
table inet fw {{
	chain input {{
		type filter hook input priority filter; policy drop;
		ct state established,related accept
		iifname "lo" accept
		tcp dport {SSH_STAND_IN} ct state new accept
	}}
}}
"""
STATELESS = f"""
table inet fw {{
	chain input {{
		type filter hook input priority filter; policy drop;
		iifname "lo" accept
		tcp dport {SSH_STAND_IN} accept
	}}
}}
"""
NAT = """
table ip nat {
	chain postrouting {
		type nat hook postrouting priority srcnat; policy accept;
		oifname "eth0" masquerade
	}
}
"""


def entries(lab: Lab) -> list[str]:
    """The connections that conntrack of vl-server tracks, one line each as the kernel prints it."""
    return lab.run("server", "cat", "/proc/net/nf_conntrack").stdout.splitlines()


# The connection as the first direction of an entry names it. The rest of the line (timeout, state)
# changes from second to second, so two readings are compared by this.
ORIGINAL = re.compile(r"src=\S+ dst=\S+ (?:sport=\d+ dport=\d+|type=\d+ code=\d+ id=\d+)")


def connections(lines: list[str]) -> set[str]:
    return {match[0] for line in lines if (match := ORIGINAL.search(line))}


def about(lines: list[str], limit: int = 3) -> str:
    return f"{len(lines)} entries, for example:\n" + "\n".join(lines[:limit])


def ruleset(lab: Lab) -> str:
    return lab.run("server", NFT, "list", "ruleset").stdout


def load(lab: Lab, name: str, text: str) -> None:
    """Load a ruleset of another firewall into vl-server (a file, because run() has no stdin)."""
    path = lab.tmp / f"{name}.nft"
    path.write_text(text)
    lab.run("server", NFT, "-f", str(path))


class Flood(NamedTuple):
    node: str  # where it starts
    source: str  # its address, as conntrack shows it
    target: str  # the server's address that it connects to
    port: int


# Everything that is not the tunnel and has a way to the server: the WAN router to the VPN's port
# and to an unrelated port, and a host of the LAN to the same unrelated port on the server's LAN
# address (the LAN is not the tunnel: only the replies to the client need tracking there).
FLOODS = (
    Flood("wan", WAN_ROUTER, SERVER_WAN, PORT),
    Flood("wan", WAN_ROUTER, SERVER_WAN, OTHER_PORT),
    Flood("lan", LAN_HOST, LAN_GATEWAY, OTHER_PORT),
)


def flood_everywhere(lab: Lab) -> dict[Flood, int]:
    """All the floods of FLOODS at the same time: silent connections, FLOOD_RATE per second each.
    The number of connections that were really made, by flood."""
    running = {
        flood: lab.flood(
            FLOOD_RATE, FLOOD_SECONDS, node=flood.node, server=flood.target, port=flood.port
        )
        for flood in FLOODS
    }
    opened = {flood: int(peer_result(program)["opened"]) for flood, program in running.items()}
    for flood, count in opened.items():
        assert count >= OPENED_AT_LEAST, f"{flood} made only {count} connections"
    return opened


def test_a_flood_from_outside_the_tunnel_makes_no_entries_and_without_the_rule_it_does(
    lab: Lab,
) -> None:
    """T18 F14. TCP floods from the WAN to the VPN's port and to an unrelated port, one from the LAN
    to that port, and pings: no entry in the table. The same traffic with the two exemption chains
    emptied makes one entry per connection, so that the zero is not a count that cannot see. After
    `down` nothing is tracked any more, and `down` twice is harmless."""
    lab.server()
    # 0.0.0.0: the service answers on the WAN address and on the LAN address of the server.
    lab.web_server("server", "0.0.0.0", OTHER_PORT, "a service of the server")
    lab.gateway()
    assert entries(lab) == [], "the table of a fresh lab is not empty"

    flood_everywhere(lab)
    assert lab.ping("wan", SERVER_WAN, count=3, wait=0.5).received == 3, "the server is cut off"
    outside = entries(lab)
    assert outside == [], "traffic from outside the tunnel is tracked: " + about(outside)

    # The control: the same traffic, the same rules, without the exemption.
    for chain in EXEMPTION:
        lab.run("server", NFT, "flush", "chain", "ip", "busvpn", chain)
    opened = flood_everywhere(lab)
    lab.ping("wan", SERVER_WAN, count=3, wait=0.5)
    tracked = entries(lab)
    for flood, count in opened.items():
        made = [
            line
            for line in tracked
            if f"src={flood.source} dst={flood.target} " in line and f"dport={flood.port} " in line
        ]
        assert len(made) >= count * 9 // 10, f"{flood}: {count} connections, {about(made)}"
    assert any(" icmp " in line for line in tracked), "the pings are not tracked either"

    # `down` switches tracking off with the rest: nothing new appears, and a second `down` is fine.
    for _ in range(2):
        lab.gateway("down")
        assert ruleset(lab) == "", "something of ours is left after down"
    for port in (PORT, OTHER_PORT):
        assert lab.probe("wan", SERVER_WAN, port) == "connected"
    new = connections(entries(lab)) - connections(tracked)
    assert not new, f"connections are still tracked after down: {sorted(new)}"


def test_the_tunnel_is_still_tracked_and_the_firewall_still_decides(lab: Lab) -> None:
    """T18 F14, D02. The rules need tracking for the tunnel: ping and a TCP connection from the
    client to the LAN host work, their entries are in the table and the rule "replies of the LAN to
    the client" counts. The server's own connection through the tunnel is answered (the rule for
    its replies counts). A connection that the LAN host starts towards the client is dropped by the
    last rule of the forward chain: `ct state` still decides, and the first connection above is
    the control that it lets the replies through."""
    lab.server()
    lab.gateway()
    lab.web_server()
    lab.client()
    private = lab.web_server("client", TUNNEL_CLIENT, CLIENT_SERVICE, "a service on the client")

    before = lab.firewall_counters()
    assert lab.ping("client", LAN_HOST, count=3, wait=0.5).received == 3
    page = lab.fetch("client", URL)
    assert PAGE_MARKER in page.stdout, f"{page.returncode}: {page.stderr}"
    counted = lab.counted(before)
    assert counted.get(RULE_REPLIES, 0) >= 4, f"the replies of the LAN are not counted: {counted}"
    assert RULE_FORWARD_DROP not in counted, counted
    mine = [line for line in entries(lab) if f"src={TUNNEL_CLIENT} dst={LAN_HOST} " in line]
    assert any(" icmp " in line for line in mine), f"no entry of the ping: {about(mine)}"
    assert any("dport=80 " in line for line in mine), f"no entry of the page: {about(mine)}"

    # The other way round, started by the server: output goes through the tunnel and is tracked.
    before = lab.firewall_counters()
    assert lab.probe("server", TUNNEL_CLIENT, CLIENT_SERVICE) == "connected"
    assert RULE_OWN_REPLIES in lab.counted(before), "the replies to the server are not recognised"

    # Started by the LAN host: dropped, and the service on the client never sees it.
    before = lab.firewall_counters()
    attempt = lab.fetch("lan", f"http://{TUNNEL_CLIENT}:{CLIENT_SERVICE}/")
    assert attempt.returncode == CURL_TIMEOUT, f"{attempt.returncode}: {attempt.stderr}"
    assert set(lab.counted(before)) == {RULE_FORWARD_DROP}
    assert not REQUEST.search(private.log), private.log

    # What the server drops is not confirmed, so it leaves no entry: the client's attempt on the
    # VPN's port at the server's tunnel address times out and is not in the table. The control is
    # the ping to the same address, which is let through and is.
    assert lab.ping("client", TUNNEL_SERVER, count=1, wait=0.5).received == 1
    assert lab.probe("client", TUNNEL_SERVER, PORT) == "timeout"
    to_server = [
        line for line in entries(lab) if f"src={TUNNEL_CLIENT} dst={TUNNEL_SERVER} " in line
    ]
    assert any(" icmp " in line for line in to_server), "no entry of the ping: " + about(to_server)
    dropped = [line for line in to_server if f"dport={PORT} " in line]
    assert not dropped, "a dropped connection is in the table: " + about(dropped)

    # `down` removes the lot, also when it is repeated.
    for _ in range(2):
        lab.gateway("down")
        assert ruleset(lab) == ""
        assert forwarding(lab) == "0"


def test_up_refuses_before_it_changes_anything_next_to_a_firewall_that_needs_conntrack(
    lab: Lab,
) -> None:
    """T18 F14, the safety of SSH. Another table with `ct state established,related accept` (or NAT)
    does not recognise packets that we have taken out of tracking, so `up` ends with 78 and has
    changed nothing: the table, ip_forward and the service behind the other firewall are as they
    were. The control is the same `up` without that table, which works."""
    lab.web_server("server", SERVER_WAN, SSH_STAND_IN, "the stand-in for SSH")

    for name, text, table in (("stateful", STATEFUL, "inet fw"), ("nat", NAT, "ip nat")):
        load(lab, name, text)
        before = ruleset(lab)
        if name == "stateful":  # the service is reachable through the other firewall
            assert lab.probe("wan", SERVER_WAN, SSH_STAND_IN) == "connected"

        done = server_net(lab, "up")

        assert done.returncode == 78, f"{name}: exit code {done.returncode}:\n{done.stderr}"
        assert "table " in done.stderr and "nothing changed" in done.stderr, done.stderr
        assert ruleset(lab) == before, f"{name}: the rules were changed by the refused up"
        assert not rules_loaded(lab)
        assert forwarding(lab) == "0"
        if name == "stateful":
            assert lab.probe("wan", SERVER_WAN, SSH_STAND_IN) == "connected", "SSH would be cut"
        lab.run("server", NFT, "delete", "table", *table.split())

    assert server_net(lab, "up").returncode == 0, "without the other firewall `up` does not work"
    assert rules_loaded(lab)
    assert forwarding(lab) == "1"


def test_a_firewall_without_conntrack_is_left_alone_and_a_stateful_one_loaded_later_is_reported(
    lab: Lab,
) -> None:
    """T18 F14. The refusal is for firewalls that need tracking, not for every firewall: a table
    with policy drop and no `ct` lets `up` work and its service stays reachable. What `up` cannot
    prevent is a stateful firewall that is loaded after it: that one is cut off from the traffic
    that is not tracked (here: the stand-in for SSH times out), which is why the refusal exists.
    `status` says so, and `down` brings the service back."""
    lab.web_server("server", SERVER_WAN, SSH_STAND_IN, "the stand-in for SSH")

    load(lab, "stateless", STATELESS)
    assert server_net(lab, "up").returncode == 0
    assert rules_loaded(lab)
    assert lab.probe("wan", SERVER_WAN, SSH_STAND_IN) == "connected"
    assert "WARNING" not in server_net(lab, "status").stdout
    assert server_net(lab, "down").returncode == 0
    lab.run("server", NFT, "delete", "table", "inet", "fw")

    assert server_net(lab, "up").returncode == 0
    load(lab, "stateful", STATEFUL)
    assert lab.probe("wan", SERVER_WAN, SSH_STAND_IN) == "timeout", "the limit has gone, update it"
    status = server_net(lab, "status").stdout
    assert "WARNING: table inet fw uses connection tracking" in status, status
    assert server_net(lab, "down").returncode == 0
    assert lab.probe("wan", SERVER_WAN, SSH_STAND_IN) == "connected", "down did not bring it back"
