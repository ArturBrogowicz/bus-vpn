"""R5, R8: what the client changes on the system while it runs, and that it leaves nothing behind.

There are no routes to the private LAN yet (T10, T11). When T11 adds them, the tests below
stay correct: they ask for the on-link route and for "nothing else changed or removed".
"""

import json
import signal

import pytest

from .harness import LAN_NET, TUNNEL_CLIENT, TUNNEL_SERVER, Lab, wait_until


def routes(lab: Lab, node: str) -> list[dict[str, object]]:
    done = lab.run(node, "ip", "-j", "-4", "route", "show", "table", "main")
    parsed: list[dict[str, object]] = json.loads(done.stdout)
    return parsed


def test_connected_client_has_the_tunnel_on_link_and_the_default_route_untouched(lab: Lab) -> None:
    """R5, R8, R7. While connected, 10.10.10.0/24 is on-link on tun0 with MTU 1400. Every route that
    existed before is still there, unchanged, and the default route in particular."""
    lab.server()
    before = routes(lab, "client")
    default = [route for route in before if route["dst"] == "default"]
    assert len(default) == 1, f"the lab has no single default route: {before}"
    lab.client()

    after = routes(lab, "client")
    tunnel = [route for route in after if route["dst"] == "10.10.10.0/24"]
    assert len(tunnel) == 1, f"routes of the client: {after}"
    # On-link: no gateway, directly reachable (scope link), made by the kernel for the address.
    assert tunnel[0]["dev"] == "tun0" and tunnel[0]["scope"] == "link", tunnel
    assert "gateway" not in tunnel[0], tunnel
    assert tunnel[0]["prefsrc"] == TUNNEL_CLIENT, tunnel
    # Split tunnel: the default route is the same one, nothing was removed, nothing but the
    # tunnel was added (T11 will add the LAN, and its test says so).
    assert [route for route in after if route["dst"] == "default"] == default
    assert all(route in after for route in before), f"routes lost: before {before}, after {after}"
    added = [route for route in after if route not in before]
    assert tunnel[0] in added
    assert all(route["dst"] in ("10.10.10.0/24", LAN_NET) for route in added), added

    for node, address in (("client", TUNNEL_CLIENT), ("server", TUNNEL_SERVER)):
        link = json.loads(lab.run(node, "ip", "-j", "addr", "show", "dev", "tun0").stdout)[0]
        assert link["mtu"] == 1400, f"{node} tun0: {link}"
        assert "UP" in link["flags"]
        assert [
            (a["local"], a["prefixlen"]) for a in link["addr_info"] if a["family"] == "inet"
        ] == [(address, 24)]


@pytest.mark.parametrize(
    ("sig", "exit_code", "server_sees"),
    [
        (signal.SIGINT, 0, "the client ended it: SHUTDOWN"),
        (signal.SIGTERM, 0, "the client ended it: SHUTDOWN"),
        # No chance to say goodbye: the server only sees the connection break.
        (signal.SIGKILL, -9, "connection lost"),
    ],
    ids=lambda value: value.name if isinstance(value, signal.Signals) else None,
)
def test_nothing_is_left_after_the_client_ends(
    lab: Lab, sig: signal.Signals, exit_code: int, server_sees: str
) -> None:
    """R5, R8. After SIGINT, SIGTERM and SIGKILL the links and routes of the client are exactly as
    they were before it started, the program is gone, and the server has noticed and goes on."""
    server = lab.server()
    before = lab.net_state("client")
    watch = lab.watch_links("client")
    client = lab.client()
    # The guard against false success: the client did change the system while it ran, and the
    # monitor saw it. Without these two the comparison below would hold for any client.
    assert "tun0" in watch.events, f"the link monitor missed tun0:\n{watch.events}"
    assert lab.net_state("client") != before

    assert client.stop(sig) == exit_code
    wait_until("the process to be gone", lambda: not client.alive)
    after = lab.wait_for_state("client", before)
    assert after == before, (
        f"left behind (+) or removed (-):\n{lab.describe_changes(before, after)}"
    )
    assert "Deleted" in watch.events and "tun0" in watch.events.split("Deleted")[-1]

    server.wait_for(rf"session of 'client1' ended: {server_sees}", timeout=5)
    assert server.alive
    if sig is not signal.SIGKILL:
        assert "Traceback" not in client.log
        assert "closed TUN device tun0" in client.log
