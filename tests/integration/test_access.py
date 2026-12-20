"""R5, R7, D02: the private LAN is reachable through the tunnel and only through it, and the rest of
the client's traffic stays where it was (split tunnel). The real programs, the real firewall of
deploy/server-net.sh, a real web server in vl-lan and curl.

The guard against false success is the lab itself: `check` has proved that vl-client cannot reach
10.10.20.2, and every test below repeats that with the web server's own log, which names every
address that ever asked for the page.
"""

import json
import re
import signal

from .harness import (
    CLIENT_WAN,
    LAN_GATEWAY,
    LAN_HOST,
    PAGE_MARKER,
    SERVER_WAN,
    TUNNEL_CLIENT,
    Lab,
)
from .wire import echo_requests, marker_frames

URL = f"http://{LAN_HOST}/"
CURL_TIMEOUT = 28  # curl's exit code for "no answer in time"
REQUEST = re.compile(r'^(\S+) - - \[[^\]]+\] "GET / HTTP/1\.[01]" 200', re.MULTILINE)
# Addresses on the WAN side: the server, the WAN router and one that nobody owns in the lab.
WAN_ADDRESSES = (SERVER_WAN, "203.0.113.1", "8.8.8.8")


def default_routes(lab: Lab, node: str = "client") -> list[dict[str, object]]:
    """The default route(s) of a node as the kernel prints them, field by field."""
    shown: list[dict[str, object]] = json.loads(
        lab.run(node, "ip", "-j", "route", "show", "default").stdout
    )
    return shown


def device_for(lab: Lab, destination: str) -> str:
    """The device that the kernel of the client would use for this destination."""
    shown = json.loads(lab.run("client", "ip", "-j", "route", "get", destination).stdout)
    return str(shown[0]["dev"])


def test_the_page_answers_only_while_the_client_runs_and_comes_from_the_tunnel_address(
    lab: Lab,
) -> None:
    """R5, R7, D02. The web page on 10.10.20.2 does not answer without the client, answers while
    it runs, does not answer after it ended. The web server sees the client's tunnel address
    (no NAT), and the default route is the same route before, during and after."""
    server = lab.server()
    lab.gateway()  # forwarding and the firewall: the server is the LAN's gateway
    web = lab.web_server()
    default = default_routes(lab)
    assert len(default) == 1, f"the lab has no single default route: {default}"

    # Before: no answer, and the reason is that the request never got anywhere near the web
    # server. The lab sends it towards the WAN, where 10.0.0.0/8 is a black hole.
    assert device_for(lab, LAN_HOST) == "eth0"
    before = lab.fetch("client", URL)
    assert before.returncode == CURL_TIMEOUT, f"{before.returncode}: {before.stderr}"
    assert not REQUEST.search(web.log), f"the web server was asked without a tunnel:\n{web.log}"

    client = lab.client()
    assert default_routes(lab) == default, "the client changed the default route"
    assert device_for(lab, LAN_HOST) == "tun0"
    # Only the configured networks go into the tunnel: not a neighbour of the LAN, not a wider
    # private range, not the address of the server itself.
    for outside in ("10.10.30.1", "10.10.21.1", "10.0.0.1", "10.11.20.1", SERVER_WAN):
        assert device_for(lab, outside) == "eth0", f"{outside} is routed into the tunnel"
    during = lab.fetch("client", URL)
    assert during.returncode == 0, f"{during.returncode}: {during.stderr}"
    assert PAGE_MARKER in during.stdout
    # The web server saw the client's own tunnel address: not the server's address in the LAN, and
    # not a translated one. Everything it logged is that one request.
    assert REQUEST.findall(web.log) == [TUNNEL_CLIENT], web.log
    assert LAN_GATEWAY not in web.log

    assert client.stop(signal.SIGINT) == 0
    assert default_routes(lab) == default
    assert device_for(lab, LAN_HOST) == "eth0"
    after = lab.fetch("client", URL)
    assert after.returncode == CURL_TIMEOUT, f"{after.returncode}: {after.stderr}"
    assert REQUEST.findall(web.log) == [TUNNEL_CLIENT], "the web server was asked after the end"
    assert server.alive


def test_the_page_is_readable_inside_the_tunnel_and_the_wan_addresses_stay_outside(
    lab: Lab,
) -> None:
    """R5, R7, R10. The marker of the page is readable on tun0 and in the LAN, and not on the WAN.
    A packet to a WAN address (the server's, the router's, an unreachable one) goes out the WAN
    interface and never enters tun0, while the tunnel is up."""
    lab.server()
    lab.gateway()
    lab.web_server()
    wan = lab.capture("wan", "c0")
    lan = lab.capture("lan", "eth0")
    client = lab.client()
    tun = lab.capture("client", "tun0")

    page = lab.fetch("client", URL)
    assert PAGE_MARKER in page.stdout, f"{page.returncode}: {page.stderr}"
    for address in WAN_ADDRESSES:
        answers = lab.ping("client", address, count=3, wait=0.5)
        # 8.8.8.8 has no owner: no answer there is the control that a reply is not a given.
        assert answers.received == (0 if address == "8.8.8.8" else 3), answers.output
    assert client.alive
    tun_pcap, lan_pcap, wan_pcap = tun.stop(), lan.stop(), wan.stop()

    # The positive controls come first: the marker is on both sides of the server.
    assert marker_frames(tun_pcap, PAGE_MARKER) >= 1, "the page did not come through tun0"
    assert marker_frames(lan_pcap, PAGE_MARKER) >= 1, "the page did not come from the LAN"
    assert marker_frames(wan_pcap, PAGE_MARKER) == 0, "the page is readable on the WAN"
    # The tunnel carried data in this time (this is what makes the zero above mean something).
    assert wan_pcap.count(f"ip.src=={CLIENT_WAN} && tcp.len>0") > 0

    # The pings to WAN addresses were on the WAN, and not in the tunnel.
    wanted = " || ".join(f"ip.dst=={address}" for address in WAN_ADDRESSES)
    for address in WAN_ADDRESSES:
        sent = echo_requests(wan_pcap, CLIENT_WAN, address)
        assert sent == 3, f"{sent} echo requests to {address} on the WAN, expected 3"
    assert tun_pcap.count(wanted) == 0, "a packet to a WAN address entered tun0"
    assert tun_pcap.count("ip.dst==10.10.20.2") >= 1  # what does enter tun0 is the private traffic
