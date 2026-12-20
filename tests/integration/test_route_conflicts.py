"""R5, R7, D02, D31: the client must not start when a route of the machine would send private
traffic around the VPN, unencrypted, and must say which route it is. The existing network
configuration is the user's, so nothing may be changed or left behind either.

The conflicts are real routes and rules in vl-client. Each case is a different way for the kernel to
prefer another way than our route: the same network, a part of one of the two networks (more
specific, so it wins), and a policy rule that is looked at before the table at all. The control for
every case is the same client with the conflict removed: it connects, so the refusal was the
conflict's doing.
"""

import json
import re
import signal

import pytest

from .harness import LAN_HOST, PAGE_MARKER, Lab
from .test_access import REQUEST, URL, device_for

CLIENT_GATEWAY = "198.51.100.1"
EXIT_OTHER_FAILURE = 1  # busvpn client: not a certificate, not the network


def _routing(lab: Lab) -> dict[str, object]:
    """Everything that decides where packets go in vl-client: links, addresses, routes of every
    table, and the policy rules."""
    state: dict[str, object] = dict(lab.net_state("client"))
    state["rules"] = json.loads(lab.run("client", "ip", "-j", "-4", "rule").stdout)
    return state


def _kernel_state(routing: dict[str, object]) -> dict[str, object]:
    """The part of _routing() that Lab.net_state() returns."""
    return {key: routing[key] for key in ("links", "addresses", "routes")}


@pytest.mark.parametrize(
    ("setup", "undo", "sentence", "device_appears"),
    [
        pytest.param(
            [["route", "add", "10.10.20.0/24", "via", CLIENT_GATEWAY]],
            [["route", "del", "10.10.20.0/24"]],
            r"cannot route 10\.10\.20\.0/24 into the tunnel: this machine already has a route to "
            r"10\.10\.20\.0/24 on eth0",
            False,
            id="same-network",
        ),
        pytest.param(
            [["route", "add", "10.10.20.128/25", "via", CLIENT_GATEWAY]],
            [["route", "del", "10.10.20.128/25"]],
            r"cannot route 10\.10\.20\.0/24 into the tunnel: this machine already has a route to "
            r"10\.10\.20\.128/25 on eth0",
            False,
            id="part-of-the-lan",
        ),
        pytest.param(
            [["route", "add", "10.10.10.64/26", "via", CLIENT_GATEWAY]],
            [["route", "del", "10.10.10.64/26"]],
            r"cannot route 10\.10\.10\.0/24 into the tunnel: this machine already has a route to "
            r"10\.10\.10\.64/26 on eth0",
            False,
            id="part-of-the-tunnel-network",
        ),
        pytest.param(
            [
                ["route", "add", "10.10.20.0/24", "via", CLIENT_GATEWAY, "table", "100"],
                ["rule", "add", "to", "10.10.20.0/24", "lookup", "100", "priority", "100"],
            ],
            [
                ["rule", "del", "to", "10.10.20.0/24", "lookup", "100", "priority", "100"],
                ["route", "del", "10.10.20.0/24", "table", "100"],
            ],
            r"the kernel would send packets for 10\.10\.20\.1 through eth0, not through tun0: "
            r"a policy rule or another VPN overrides our route",
            True,  # only the kernel's answer after the route was added shows it: tun0 existed
            id="policy-rule",
        ),
    ],
)
def test_a_conflicting_route_stops_the_client_and_leaves_nothing_behind(
    lab: Lab,
    setup: list[list[str]],
    undo: list[list[str]],
    sentence: str,
    device_appears: bool,
) -> None:
    """R5, R7, D02. Exit code 1 and a sentence that names the route (or the rule's effect), the
    session that the server had started is ended, and the machine's routing is what it was before,
    conflict included. A conflict between routes is found before the device exists; a policy rule
    only after our route is in, and then the device and the route are removed again."""
    server = lab.server()
    for command in setup:
        lab.run("client", "ip", *command)
    before = _routing(lab)
    watch = lab.watch_links("client")

    client = lab.client(wait=False)
    assert client.wait_exit(timeout=15) == EXIT_OTHER_FAILURE, client.failure_text("exit code")
    # The last line is the sentence for the user; before it come the log lines of what was done.
    message = client.log.strip().splitlines()[-1]
    assert message.startswith("busvpn: error: "), message
    if not device_appears:
        assert client.log.strip() == message, "nothing was done before the refusal"
    assert re.search(sentence, message), message

    assert ("tun0" in watch.events) is device_appears, watch.events
    lab.wait_for_state("client", _kernel_state(before))  # the kernel removes a device a moment late
    assert _routing(lab) == before, "the client left something behind, or changed something"
    server.wait_for(r"session of 'client1' ended", timeout=5)  # it had logged in, and left
    assert server.alive

    # The control: with the conflict removed the same client starts and works.
    for command in undo:
        lab.run("client", "ip", *command)
    client = lab.client()
    assert lab.ping("client", "10.10.10.1", count=3).received == 3
    assert client.stop(signal.SIGINT) == 0


def test_a_wider_route_is_no_conflict_and_the_page_comes_through_the_tunnel(lab: Lab) -> None:
    """R5, R7, D02. A route to 10.0.0.0/8 through the WAN is wider than the LAN, so the kernel
    prefers ours (longest prefix) and nothing leaks: the client starts, the page on 10.10.20.2
    comes through tun0, an address in 10.0.0.0/8 that is not ours still goes the old way, and
    afterwards the machine is as before, the wider route unchanged."""
    server = lab.server()
    lab.gateway()
    web = lab.web_server()
    lab.run("client", "ip", "route", "add", "10.0.0.0/8", "via", CLIENT_GATEWAY)
    before = _routing(lab)
    wide = lab.run("client", "ip", "-j", "route", "show", "10.0.0.0/8").stdout

    # The guard: without the tunnel the page is not reachable even though a route "to" it exists.
    assert device_for(lab, LAN_HOST) == "eth0"
    assert lab.fetch("client", URL).returncode == 28
    assert not REQUEST.search(web.log)

    def main_table() -> set[str]:
        shown = json.loads(lab.run("client", "ip", "-j", "-4", "route", "show").stdout)
        return {route["dst"] for route in shown}

    routes_before = main_table()
    client = lab.client()
    # The client added exactly what it was configured with, not a wider network that would also
    # take 10.10.0.0/16 or 10.0.0.0/8 into the tunnel.
    assert main_table() - routes_before == {"10.10.10.0/24", "10.10.20.0/24"}
    assert device_for(lab, LAN_HOST) == "tun0"
    assert device_for(lab, "10.99.0.1") == "eth0", "the wider route lost its other addresses"
    assert device_for(lab, "10.10.30.1") == "eth0", "a neighbour of the LAN is in the tunnel"
    page = lab.fetch("client", URL)
    assert PAGE_MARKER in page.stdout, f"{page.returncode}: {page.stderr}"
    assert REQUEST.findall(web.log) == ["10.10.10.2"]
    assert lab.run("client", "ip", "-j", "route", "show", "10.0.0.0/8").stdout == wide

    assert client.stop(signal.SIGINT) == 0
    lab.wait_for_state("client", _kernel_state(before))
    assert _routing(lab) == before
    assert server.alive
