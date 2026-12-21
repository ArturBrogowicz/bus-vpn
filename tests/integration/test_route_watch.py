"""R7, D33: the client ends, at once and with the reason, when a route or rule makes private traffic
leave another way than through tun0, in every state in which it can be, and it does not end for
changes that are none of its business.

The unit tests (tests/unit/test_routes.py section 7, tests/unit/test_client.py section 11) know the
logic with a fake kernel. What the lab adds: the kernel really reports each of these changes on
the netlink socket, the real `ip` answers the check, the device and the routes of the client are
really gone afterwards, and the server really ends the session.

The routes and rules are injected in vl-client with `ip`, as a malicious DHCP server, a careless
administrator, NetworkManager or Docker would. The injection that every case here uses to end the
client was seen to be harmful by the client's own check: it names the route or the rule, and so the
sentence is the proof that the client ended for this reason and not for another.

T18 (F11): `ip route get` for one address does not show a policy rule that selects by protocol or
by a range that leaves out the first host. The client therefore compares the rules with those of
its start, and reads the routes of every table. Where that leaves a limit (a rule that is there
at the start is trusted) the last test shows the plaintext on eth0, as the review saw it.
"""

import re
import signal
from collections.abc import Callable
from dataclasses import dataclass

import pytest

from .harness import (
    CLIENT_WAN,
    CUT_WAN,
    LAN_GATEWAY,
    LAN_HOST,
    PAGE_MARKER,
    PORT,
    SERVER_WAN,
    SESSION_ENDED,
    TUNNEL_SERVER,
    Lab,
    Program,
    wait_until,
)
from .test_access import URL, device_for
from .wire import echo_requests, marker_frames

CLIENT_GATEWAY = "198.51.100.1"
EXIT_OTHER_FAILURE = 1  # busvpn client: the machine's routing, not the server and not the network
# The end after a change is at once: the kernel reports it within milliseconds, and the whole
# command and the exit take about 0.1 s in the lab. A timer of 5 s or the dead peer detection of
# 15 s must fail this, a slow machine must not.
AT_ONCE = 3.0
# What a message about a rule says after the rule (routes.refuse_rule_changes).
AROUND_THE_VPN = r", which could send traffic around the VPN, unencrypted"
# What every one of these ends says at the end (routes.RouteWatch.poll).
STOPPED = (
    r"The VPN has stopped: traffic for 10\.10\.10\.0/24, 10\.10\.20\.0/24 is not protected now$"
)
# The kernel's own answer for an address: which device it would use, in the sentence of
# routes.verify_routes().
WOULD_LEAVE = r"the kernel would send packets for {address} through eth0, not through tun0: "


@dataclass(frozen=True)
class Redirect:
    """One way to send private traffic elsewhere: what to run in vl-client, what undoes it, and
    what the sentence of the client says. `prepare` is run before the client starts: a rule that
    is there at the start is trusted, and a change of it is what the case injects."""

    inject: tuple[tuple[str, ...], ...]  # `ip` arguments, one command each
    undo: tuple[tuple[str, ...], ...]
    sentence: str
    prepare: tuple[tuple[str, ...], ...] = ()


# A default route through eth0 in table 100: where a rule sends traffic to leave unencrypted.
VIA_TABLE_100 = (("route", "add", "default", "via", CLIENT_GATEWAY, "table", "100"),)
UNDO_TABLE_100 = (("route", "del", "default", "table", "100"),)
UNDO_TABLE_100_RULE = (("rule", "del", "pref", "100"),)

REDIRECTS = {
    "host-route": Redirect(
        inject=(("route", "add", f"{LAN_HOST}/32", "via", CLIENT_GATEWAY),),
        undo=(("route", "del", f"{LAN_HOST}/32"),),
        sentence=r"cannot route 10\.10\.20\.0/24 into the tunnel: this machine already has a route "
        r"to 10\.10\.20\.2/32 on eth0",
    ),
    # Two halves that together cover the LAN. The first one already ends the client.
    "two-halves-of-the-lan": Redirect(
        inject=(
            ("route", "add", "10.10.20.0/25", "via", CLIENT_GATEWAY),
            ("route", "add", "10.10.20.128/25", "via", CLIENT_GATEWAY),
        ),
        undo=(("route", "del", "10.10.20.0/25"), ("route", "del", "10.10.20.128/25")),
        sentence=r"cannot route 10\.10\.20\.0/24 into the tunnel: this machine already has a route "
        r"to 10\.10\.20\.(?:0|128)/25 on eth0",
    ),
    "part-of-the-tunnel-network": Redirect(
        inject=(("route", "add", "10.10.10.0/25", "via", CLIENT_GATEWAY),),
        undo=(("route", "del", "10.10.10.0/25"),),
        sentence=r"cannot route 10\.10\.10\.0/24 into the tunnel: this machine already has a route "
        r"to 10\.10\.10\.0/25 on eth0",
    ),
    # T18. A default route in table 100 changes nothing by itself and must not end the client (it
    # is wider than ours); the rule that sends the LAN to that table is what overrides ours.
    # `route get` for the first host would show this one, the rules below it would not.
    "policy-rule-to-another-table": Redirect(
        inject=(
            *VIA_TABLE_100,
            ("rule", "add", "to", "10.10.20.0/24", "lookup", "100", "priority", "100"),
        ),
        undo=(*UNDO_TABLE_100_RULE, *UNDO_TABLE_100),
        sentence=r"a policy rule was added: pref 100 to 10\.10\.20\.0/24 lookup 100"
        + AROUND_THE_VPN,
    ),
    # The two rules of the review of M4: the answer of `route get` for the first host of the LAN is
    # still tun0, and traffic leaves on eth0 (see the last test).
    "rule-for-two-hosts-of-the-lan": Redirect(
        inject=(
            *VIA_TABLE_100,
            ("rule", "add", "pref", "100", "to", "10.10.20.2/31", "lookup", "100"),
        ),
        undo=(*UNDO_TABLE_100_RULE, *UNDO_TABLE_100),
        sentence=r"a policy rule was added: pref 100 to 10\.10\.20\.2/31 lookup 100"
        + AROUND_THE_VPN,
    ),
    "rule-for-icmp": Redirect(
        inject=(*VIA_TABLE_100, ("rule", "add", "pref", "100", "ipproto", "icmp", "lookup", "100")),
        undo=(*UNDO_TABLE_100_RULE, *UNDO_TABLE_100),
        sentence=r"a policy rule was added: pref 100 ipproto icmp lookup 100" + AROUND_THE_VPN,
    ),
    # A rule that was there at the start is trusted. That it goes away is a difference as well.
    "rule-removed": Redirect(
        prepare=(("rule", "add", "pref", "100", "ipproto", "icmp", "lookup", "100"),),
        inject=(("rule", "del", "pref", "100"),),
        undo=(),
        sentence=r"a policy rule was removed: pref 100 ipproto icmp lookup 100" + AROUND_THE_VPN,
    ),
    # A route to one host of the LAN is found in any table, not only in the main one.
    "one-host-in-another-table": Redirect(
        inject=(("route", "add", f"{LAN_HOST}/32", "via", CLIENT_GATEWAY, "table", "100"),),
        undo=(("route", "del", f"{LAN_HOST}/32", "table", "100"),),
        sentence=r"cannot route 10\.10\.20\.0/24 into the tunnel: this machine already has a route "
        r"to 10\.10\.20\.2/32 on eth0 in table 100",
    ),
    # Nothing to undo in the two cases below: with the client the device and its routes are gone.
    "our-route-deleted": Redirect(
        inject=(("route", "del", "10.10.20.0/24", "dev", "tun0"),),
        undo=(),
        sentence=WOULD_LEAVE.format(address=r"10\.10\.20\.1") + r".*or our route is gone",
    ),
    "tun0-set-down": Redirect(
        inject=(("link", "set", "tun0", "down"),),
        undo=(),
        sentence=WOULD_LEAVE.format(address=r"10\.10\.10\.1") + r".*or our route is gone",
    ),
    # Rules are compared before the kernel is asked, so a rule that makes the question fail is
    # named as the rule that was added. The question that fails (fail closed) is the start case
    # "prohibit-rule" of test_route_conflicts.py.
    "prohibit-rule": Redirect(
        inject=(("rule", "add", "to", "10.10.20.0/24", "prohibit", "priority", "100"),),
        undo=(("rule", "del", "to", "10.10.20.0/24", "priority", "100"),),
        sentence=r"a policy rule was added: pref 100 to 10\.10\.20\.0/24 prohibit" + AROUND_THE_VPN,
    ),
}


def run_ip(lab: Lab, commands: tuple[tuple[str, ...], ...]) -> None:
    for command in commands:
        lab.run("client", "ip", *command)


def sentence_of(client: Program) -> str:
    """What the user reads: the last line of the output."""
    return client.log.strip().splitlines()[-1]


@pytest.mark.parametrize("name", REDIRECTS)
def test_a_route_around_the_tunnel_ends_the_client_and_leaves_nothing_behind(
    lab: Lab, name: str
) -> None:
    """R7, D33. With the firewall of the server up and the tunnel carrying pings, a route or rule
    that sends private traffic another way ends the client: exit code 1 within AT_ONCE, a sentence
    that names the cause and ends in "The VPN has stopped", tun0 gone, and the routing as it was
    before the client started (after our own injection is taken back). The server ends the
    session."""
    redirect = REDIRECTS[name]
    server = lab.server()
    lab.gateway()
    before = lab.routing("client")
    run_ip(lab, redirect.prepare)
    client = lab.client()
    # The guard against false success: it is the injection that ends a client that works.
    assert device_for(lab, LAN_HOST) == "tun0"
    assert lab.ping("client", LAN_HOST, count=2).received == 2
    assert lab.routing("client") != before
    if redirect.prepare:  # the rule of the start is named, once, as one that is not checked
        assert (
            client.log.count("this machine has policy rules besides local, main and default") == 1
        )

    run_ip(lab, redirect.inject)

    assert client.wait_exit(timeout=AT_ONCE) == EXIT_OTHER_FAILURE, client.failure_text("exit code")
    message = sentence_of(client)
    assert message.startswith("busvpn: error: "), message
    assert re.search(redirect.sentence, message), message
    assert re.search(STOPPED, message), message
    server.wait_for(r"session of 'client1' ended: the client ended it: SHUTDOWN", timeout=5)
    assert server.alive
    assert "tun0" not in lab.run("client", "ip", "-br", "link").stdout, "tun0 is still there"

    run_ip(lab, redirect.undo)
    after = lab.wait_for_routing("client", before)
    assert after == before, (
        f"left behind (+) or removed (-):\n{lab.describe_changes(before, after)}"
    )


# ---- the states between the connected one: the pause, connect() and the handshake ---------------

# Each function brings a connected client to one of the states of a reconnect, checks that it is
# really there, and returns; the injection comes after. The ways in are chosen so that the client is
# in the state within seconds: `ss -K` destroys the client's TCP connection from inside, so that it
# does not need 15 s of silence to notice.


def kill_connection(lab: Lab) -> None:
    """Destroy the client's TCP connection to the server at once (as a reset would)."""
    lab.run("client", "ss", "-K", "dst", SERVER_WAN, "dport", "=", str(PORT))


def sockets(lab: Lab, state: str) -> str:
    """The client's TCP connections to the server in this state (ss names)."""
    shown = lab.run("client", "ss", "-tnH", "state", state, "dst", SERVER_WAN).stdout
    return shown.strip()


def in_the_pause(lab: Lab, server: Program, client: Program) -> None:
    """The server is dead and refuses every attempt at once: after the first failed attempt the
    client waits 2 s before the next one, with no connection at all."""
    assert server.stop(signal.SIGKILL) == -9
    client.wait_for(
        r"attempt 1 failed: cannot reach the server 203\.0\.113\.2:8443: Connection refused",
        timeout=10,
    )
    client.wait_for(r"next attempt in 2 s", timeout=1)
    assert sockets(lab, "established") == "" and sockets(lab, "syn-sent") == ""


def in_connect(lab: Lab, server: Program, client: Program) -> None:
    """The WAN is cut and the connection destroyed: the next attempt sends a SYN that nobody
    answers, and connect() waits for up to 10 s."""
    lab.cut(CUT_WAN)
    kill_connection(lab)
    wait_until("a connect() that waits", lambda: sockets(lab, "syn-sent"), timeout=6)
    assert "attempt 1 failed" not in client.log


def in_the_handshake(lab: Lab, server: Program, client: Program) -> None:
    """The server is stopped (SIGSTOP) and the connection destroyed: the kernel of the server still
    accepts the new connection, so TCP is up, and nobody answers the ClientHello."""
    old = sockets(lab, "established")
    server.pause()
    kill_connection(lab)
    wait_until(
        "a new TCP connection that waits for the server's hello",
        lambda: (now := sockets(lab, "established")) and now != old,
        timeout=6,
    )
    assert "attempt 1 failed" not in client.log and "connected again" not in client.log


STATES: dict[str, Callable[[Lab, Program, Program], None]] = {
    "pause-between-attempts": in_the_pause,
    "connect-that-waits": in_connect,
    "tls-handshake": in_the_handshake,
}


@pytest.mark.parametrize("state", STATES)
def test_a_route_around_the_tunnel_ends_the_client_in_every_state_of_a_reconnect(
    lab: Lab, state: str
) -> None:
    """R7, D33. The route that a new network hands out arrives exactly when the connection broke.
    The client has its tun0 and routes in the pause between attempts, while connect() waits, and
    while the TLS handshake waits (all of them kept waiting by the lab, see the functions above),
    and in each of them a route to a LAN host through eth0 ends it within AT_ONCE: exit code 1, the
    sentence names the route, and tun0 is gone. The wait of the state is not the end: the attempt
    in progress has not failed when the client ends."""
    server = lab.server()
    before = lab.routing("client")
    client = lab.client()
    assert lab.ping("client", TUNNEL_SERVER, count=2).received == 2

    STATES[state](lab, server, client)
    assert client.alive and device_for(lab, LAN_HOST) == "tun0"
    redirect = REDIRECTS["host-route"]
    run_ip(lab, redirect.inject)

    assert client.wait_exit(timeout=AT_ONCE) == EXIT_OTHER_FAILURE, client.failure_text("exit code")
    message = sentence_of(client)
    assert re.search(redirect.sentence, message), message
    assert re.search(STOPPED, message), message
    assert "attempt 2 failed" not in client.log, "the client went on after the change"
    assert "tun0" not in lab.run("client", "ip", "-br", "link").stdout, "tun0 is still there"
    run_ip(lab, redirect.undo)
    after = lab.wait_for_routing("client", before)
    assert after == before, (
        f"left behind (+) or removed (-):\n{lab.describe_changes(before, after)}"
    )


# ---- changes that are none of the client's business -------------------------------------------

HARMLESS = {
    "an unrelated network": (("route", "add", "192.0.2.0/24", "via", CLIENT_GATEWAY),),
    # Wider than both networks, so ours is more specific and the kernel prefers it: no leak.
    "a wider route, 0.0.0.0/1": (("route", "add", "0.0.0.0/1", "via", CLIENT_GATEWAY),),
    "a new address on eth0": (("addr", "add", "198.51.100.77/24", "dev", "eth0"),),
    # T18: a route in another table leads nowhere until a rule points to the table, and it is not
    # to one of our networks. The same route to one of them is "one-host-in-another-table".
    "an unrelated route in table 100": (
        ("route", "add", "192.0.2.0/24", "via", CLIENT_GATEWAY, "table", "100"),
    ),
    # The programs are IPv4 only (D29): the watch listens to the rules of IPv4, and a rule of IPv6
    # decides nothing about the packets that the tunnel carries.
    "an IPv6 rule": (("-6", "rule", "add", "pref", "100", "ipproto", "icmp", "lookup", "100"),),
}


@pytest.mark.parametrize("control", ["host-route", "rule-for-icmp"])
def test_changes_that_leave_the_private_networks_in_the_tunnel_do_not_end_the_client(
    lab: Lab, control: str
) -> None:
    """R7, D33. An unrelated network, a wider route, a new address on eth0, an unrelated route in
    table 100 and a rule of IPv6 end nothing: the client runs on and the pings through the tunnel
    still work, after each of them. The control at the end proves that the client was watching all
    along (a client that has stopped looking passes everything above), for the routes and for the
    rules: a route to the LAN host through eth0, and an IPv4 rule that sends ICMP to a table, end
    it, each in a run of its own."""
    server = lab.server()
    lab.gateway()
    client = lab.client()
    assert lab.ping("client", LAN_HOST, count=2).received == 2

    for what, commands in HARMLESS.items():
        run_ip(lab, commands)
        # The ping is the pause in which a client that ends because of this would do it (it takes
        # a hundredth of that), and the proof that the tunnel still works.
        answers = lab.ping("client", LAN_HOST, count=4, interval=0.25)
        assert client.alive, client.failure_text(f"the client ended after {what}")
        assert answers.received == 4, f"{what}: {answers.output}"
        assert device_for(lab, LAN_HOST) == "tun0", what
    assert "The VPN has stopped" not in client.log
    assert server.alive and not re.search(SESSION_ENDED, server.log)

    # The control: the same client, the same watch, now a change that matters.
    redirect = REDIRECTS[control]
    run_ip(lab, redirect.inject)
    assert client.wait_exit(timeout=AT_ONCE) == EXIT_OTHER_FAILURE, client.failure_text("exit code")
    assert re.search(redirect.sentence, sentence_of(client)), sentence_of(client)


# ---- the limit: a rule that is there at the start is trusted -----------------------------------


def leaves_unencrypted(lab: Lab, name: str) -> None:
    """The traffic that the rule `name` selects, and the traffic that it does not select. Both go
    to the LAN; the first one must leave on eth0, the second one must come through the tunnel."""
    if name == "rule-for-two-hosts-of-the-lan":
        # 10.10.20.2/31 is .2 and .3. The server's own address in the LAN, .1, is not in it.
        assert lab.ping("client", LAN_HOST, count=3, wait=0.5).received == 0
        assert lab.ping("client", LAN_GATEWAY, count=3).received == 3
    else:
        # Every ICMP packet leaves, so the page (TCP) is the traffic that the rule does not select.
        assert lab.ping("client", LAN_HOST, count=3, wait=0.5).received == 0
        assert PAGE_MARKER in lab.fetch("client", URL).stdout


@pytest.mark.parametrize("name", ["rule-for-two-hosts-of-the-lan", "rule-for-icmp"])
def test_a_rule_that_is_there_at_the_start_is_trusted_and_its_traffic_leaves_the_known_limit(
    lab: Lab, name: str
) -> None:
    """R7, D33, F11. The two rules of the review, here at the start of the client instead of added
    while it runs: the question to the kernel for the first host of the LAN still says tun0, the
    client starts and names the rules in a WARNING, and the packets that the rule selects leave on
    eth0 in plaintext (3 echo requests to the LAN host, seen on the line of the client), while the
    ones that it does not select are inside the tunnel (the control: no echo request to the
    server's LAN address, no page on the line). The same rules, added later, end the client in the
    test above. The watch is still alive: one more rule ends the client."""
    redirect = REDIRECTS[name]
    server = lab.server()
    lab.gateway()
    lab.web_server()
    before = lab.routing("client")
    run_ip(lab, redirect.inject)  # before the client: this is the rule of its start
    line = lab.capture("client", "eth0")
    client = lab.client()
    assert device_for(lab, LAN_GATEWAY) == "tun0"  # what the check at the start asks about
    assert "pref 100" in client.log and "this machine has policy rules besides" in client.log
    # What `ip route get` says for the LAN host: it shows the first rule (the address is in it) and
    # not the second one (it does not ask for a protocol), which is why the rules are compared.
    assert device_for(lab, LAN_HOST) == (
        "eth0" if name == "rule-for-two-hosts-of-the-lan" else "tun0"
    )

    leaves_unencrypted(lab, name)
    pcap = line.stop()
    assert echo_requests(pcap, CLIENT_WAN, LAN_HOST) == 3, "the rule does not send them out"
    assert echo_requests(pcap, CLIENT_WAN, LAN_GATEWAY) == 0
    assert marker_frames(pcap, PAGE_MARKER) == 0
    assert client.alive

    # Not blind: a rule that is new ends it.
    run_ip(lab, (("rule", "add", "pref", "200", "ipproto", "udp", "lookup", "100"),))
    assert client.wait_exit(timeout=AT_ONCE) == EXIT_OTHER_FAILURE, client.failure_text("exit code")
    message = sentence_of(client)
    assert re.search(r"a policy rule was added: pref 200 ipproto udp lookup 100", message), message
    assert server.alive

    run_ip(lab, (("rule", "del", "pref", "200"), *redirect.undo))
    after = lab.wait_for_routing("client", before)
    assert after == before, (
        f"left behind (+) or removed (-):\n{lab.describe_changes(before, after)}"
    )
