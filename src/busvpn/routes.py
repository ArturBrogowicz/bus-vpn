"""The client's routes: the private networks go into the tunnel, everything else stays as it is.

This is the routing table of slide 16, set with the command of the slide:

    ip route add 10.10.20.0/24 dev tun0

What keeps the split tunnel (R7) honest:

* Routes are added, never replaced, and the default route is not touched.
* Before the device exists we refuse to start if a route of this machine would win against ours.
  Part of the private traffic would then leave unencrypted and nobody would notice.
* After adding, the kernel is asked where packets really go. A policy rule or the VPN of somebody
  else could send them elsewhere than the table says.
* There is no code that removes the routes. A route with `dev tun0` belongs to the device: the
  kernel deletes it together with tun0, also when the process is killed (SIGKILL, checked in the
  lab). So nothing can be left behind, and a reconnect (T14) keeps the routes by keeping the
  device.

`ip` is run with a list of arguments, an absolute path, a time limit and no shell. Its JSON output
(`ip -j -4`) is parsed, never its text.
"""

import json
import logging
import subprocess
from collections.abc import Iterable
from ipaddress import IPv4Address, IPv4Network
from typing import Any

log = logging.getLogger(__name__)

IP = "/usr/sbin/ip"  # absolute: /usr/sbin is not in the PATH of every user
TIMEOUT = 5.0  # seconds. A call takes a few milliseconds; this only ends a command that hangs

Route = dict[str, Any]  # one entry of the JSON that `ip -j route` prints


class RouteError(Exception):
    """The routing of this machine does not allow the VPN to start. The message says why.

    The problem is the machine's and not the connection's: trying the same connection again
    would end the same way.
    """


def refuse_conflicts(networks: Iterable[IPv4Network]) -> None:
    """Raise RouteError if a route of this machine would win against our route to a network.

    That is a route to the same network or to a part of it. A wider one (the default route,
    10.0.0.0/8) is no conflict, because ours is more specific. Only the main table is read; a
    policy rule that points elsewhere is found by verify_routes().
    """
    existing = _json("route", "show")
    for network in networks:
        for route in existing:
            destination = _destination(route)
            if destination.subnet_of(network):
                raise RouteError(
                    f"cannot route {network} into the tunnel: this machine already has a route "
                    f"to {destination} {_where(route)}, which could send traffic for {network} "
                    "around the VPN, unencrypted"
                )


def add_routes(device: str, networks: Iterable[IPv4Network]) -> None:
    """`ip route add NETWORK dev DEVICE` for each network. `add` fails if the route exists, and
    that is wanted: nothing that is already there is changed."""
    for network in networks:
        _ip("route", "add", str(network), "dev", device)
        log.info("route added: %s dev %s", network, device)


def verify_routes(device: str, server: IPv4Address, networks: Iterable[IPv4Network]) -> None:
    """Ask the kernel whether the server's tunnel address and the first host of every network
    leave through `device`. Raises RouteError if not."""
    for address in (server, *(next(iter(network.hosts())) for network in networks)):
        leaves = next(iter(_json("route", "get", str(address))), {}).get("dev")
        if leaves != device:
            raise RouteError(
                f"the kernel would send packets for {address} through {leaves or 'no device'}, "
                f"not through {device}: a policy rule or another VPN overrides our route"
            )
        log.info("route checked: %s leaves through %s", address, device)


def _ip(*args: str) -> str:
    """Run `ip` and return what it printed. Every failure is a RouteError with the command."""
    command = [IP, *args]
    text = " ".join(command)
    try:
        done = subprocess.run(
            command,
            stdin=subprocess.DEVNULL,
            capture_output=True,
            encoding="utf-8",
            errors="replace",
            timeout=TIMEOUT,
        )
    except FileNotFoundError:
        raise RouteError(f"{IP} does not exist. Install the package iproute2") from None
    except OSError as exc:
        raise RouteError(f"cannot run {IP}: {exc.strerror}") from exc
    except subprocess.TimeoutExpired:  # run() has killed the process
        raise RouteError(f"'{text}' did not finish within {TIMEOUT:g} s") from None
    if done.returncode != 0:
        reason = done.stderr.strip() or f"exit code {done.returncode}"
        raise RouteError(f"'{text}' failed: {reason}")
    return done.stdout


def _json(*args: str) -> list[Route]:
    command = ("-j", "-4", *args)
    try:
        data = json.loads(_ip(*command))
    except ValueError:
        data = None
    # An answer that is not a list of entries cannot be told from "no conflict", so it is an error.
    if not isinstance(data, list) or not all(isinstance(r, dict) for r in data):
        raise RouteError(f"'ip {' '.join(command)}' did not print the JSON that we expect")
    return data


def _destination(route: Route) -> IPv4Network:
    dst = route.get("dst")
    try:
        # `ip` prints a host route without /32. str(): a number is not a network here.
        return IPv4Network("0.0.0.0/0" if dst == "default" else str(dst))
    except ValueError:
        raise RouteError(f"cannot read the destination of the route {route}") from None


def _where(route: Route) -> str:
    """Where a route leads, for the message. A blackhole has no device, a multipath route has
    one per next hop."""
    if "dev" in route:
        return f"on {route['dev']}"
    devices = sorted({hop["dev"] for hop in route.get("nexthops", []) if "dev" in hop})
    return f"on {', '.join(devices)}" if devices else f"({route.get('type', 'without a device')})"
