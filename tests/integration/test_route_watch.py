"""R7, D33: the client ends, at once and with the reason, when a route or rule makes private traffic
leave another way than through tun0, in every state in which it can be, and it does not end for
changes that are none of its business.

The unit tests (tests/unit/test_routes.py section 7, tests/unit/test_client.py section 11) know the
logic with a fake kernel. What the lab adds: the kernel really reports each of these changes on
the netlink socket, the real `ip` answers the check, the device and the routes of the client are
really gone afterwards, and the server really ends the session.

The routes are injected in vl-client with `ip`, as a malicious DHCP server or a careless
administrator would. The injection that every case here uses to end the client was seen to be
harmful by the client's own check: it names the route, and so the sentence is the proof that the
client ended for this reason and not for another.
"""

import re
import signal
from collections.abc import Callable
from dataclasses import dataclass

import pytest

from .harness import (
    CUT_WAN,
    LAN_HOST,
    PORT,
    SERVER_WAN,
    SESSION_ENDED,
    TUNNEL_SERVER,
    Lab,
    Program,
    wait_until,
)
from .test_access import device_for

CLIENT_GATEWAY = "198.51.100.1"
EXIT_OTHER_FAILURE = 1  # busvpn client: the machine's routing, not the server and not the network
# The end after a change is at once: the kernel reports it within milliseconds, and the whole
# command and the exit take about 0.1 s in the lab. A timer of 5 s or the dead peer detection of
# 15 s must fail this, a slow machine must not.
AT_ONCE = 3.0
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
    what the sentence of the client says."""

    inject: tuple[tuple[str, ...], ...]  # `ip` arguments, one command each
    undo: tuple[tuple[str, ...], ...]
    sentence: str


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
    # The route in table 100 changes nothing by itself (and must not end the client); the rule
    # that sends the LAN to that table is what overrides ours.
    "policy-rule-to-another-table": Redirect(
        inject=(
            ("route", "add", "10.10.20.0/24", "via", CLIENT_GATEWAY, "table", "100"),
            ("rule", "add", "to", "10.10.20.0/24", "lookup", "100", "priority", "100"),
        ),
        undo=(
            ("rule", "del", "to", "10.10.20.0/24", "lookup", "100", "priority", "100"),
            ("route", "del", "10.10.20.0/24", "table", "100"),
        ),
        sentence=WOULD_LEAVE.format(address=r"10\.10\.20\.1")
        + r"a policy rule or another VPN overrides our route",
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
    # Fail closed: a check that cannot be made is not "no problem".
    "rule-that-makes-the-check-fail": Redirect(
        inject=(("rule", "add", "to", "10.10.20.0/24", "prohibit", "priority", "100"),),
        undo=(("rule", "del", "to", "10.10.20.0/24", "priority", "100"),),
        sentence=r"'/usr/sbin/ip -j -4 route get 10\.10\.20\.1' failed: RTNETLINK answers: "
        r"Permission denied",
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
    client = lab.client()
    # The guard against false success: it is the injection that ends a client that works.
    assert device_for(lab, LAN_HOST) == "tun0"
    assert lab.ping("client", LAN_HOST, count=2).received == 2
    assert lab.routing("client") != before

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
}


def test_changes_that_leave_the_private_networks_in_the_tunnel_do_not_end_the_client(
    lab: Lab,
) -> None:
    """R7, D33. An unrelated network, a wider route and a new address on eth0 end nothing: the
    client runs on and the pings through the tunnel still work, after each of them. The control
    at the end proves that the client was watching all along (a client that has stopped looking
    passes everything above): a route to the LAN host through eth0 then ends it."""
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
    redirect = REDIRECTS["host-route"]
    run_ip(lab, redirect.inject)
    assert client.wait_exit(timeout=AT_ONCE) == EXIT_OTHER_FAILURE, client.failure_text("exit code")
    assert re.search(redirect.sentence, sentence_of(client)), sentence_of(client)
