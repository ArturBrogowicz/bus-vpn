"""The client's routes: the private networks go into the tunnel, everything else stays as it is.

This is the routing table of slide 16, set with the command of the slide:

    ip route add 10.10.20.0/24 dev tun0

What keeps the split tunnel (R7) honest:

* Routes are added, never replaced, and the default route is not touched.
* Before the device exists we refuse to start if a route of this machine would win against ours.
  Part of the private traffic would then leave unencrypted and nobody would notice.
* After adding, the kernel is asked where packets really go. A policy rule or the VPN of somebody
  else could send them elsewhere than the table says.
* While the client runs, RouteWatch checks all of this again whenever the kernel reports a change
  (D33). A route that is injected later is as dangerous as one that was there at the start.
* There is no code that removes the routes. A route with `dev tun0` belongs to the device: the
  kernel deletes it together with tun0, also when the process is killed (SIGKILL, checked in the
  lab). So nothing can be left behind, and a reconnect (T14) keeps the routes by keeping the
  device.

`ip` is run with a list of arguments, an absolute path, a time limit and no shell. Its JSON output
(`ip -j -4`) is parsed, never its text.
"""

import errno
import json
import logging
import socket
import subprocess
from collections.abc import Callable, Iterable
from functools import partial
from ipaddress import IPv4Address, IPv4Network
from typing import Any, Self

log = logging.getLogger(__name__)

IP = "/usr/sbin/ip"  # absolute: /usr/sbin is not in the PATH of every user
TIMEOUT = 5.0  # seconds. A call takes a few milliseconds; this only ends a command that hangs

Route = dict[str, Any]  # one entry of the JSON that `ip -j route` prints


class RouteError(Exception):
    """The routing of this machine does not allow the VPN to start, or to go on. The message says
    why.

    The problem is the machine's and not the connection's: trying the same connection again
    would end the same way.
    """


def refuse_conflicts(networks: Iterable[IPv4Network], ours: str | None = None) -> None:
    """Raise RouteError if a route of this machine would win against our route to a network.

    That is a route to the same network or to a part of it, also a blackhole, and a multipath
    route of which one hop leaves elsewhere. A wider one (the default route, 10.0.0.0/8) is no
    conflict, because ours is more specific. Only the main table is read; a policy rule that
    points elsewhere is found by verify_routes().

    `ours` is the device of the VPN, once it exists: a route that leads only there is ours, and
    the kernel's own for the address of the device.
    """
    existing = _json("route", "show")
    for network in networks:
        for route in existing:
            destination = _destination(route)
            if destination.subnet_of(network) and _devices(route) != {ours}:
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
                f"not through {device}: a policy rule or another VPN overrides our route, "
                "or our route is gone"
            )


def check_routes(
    device: str, server: IPv4Address, tunnel: IPv4Network, lan: Iterable[IPv4Network]
) -> None:
    """What must be true as long as the VPN runs; raises RouteError if it is not.

    No route of the main table leads to a part of our networks except through `device`, and the
    kernel sends the server and the first host of each network of the LAN through it. Both are
    needed: verify_routes() sees a policy rule or our route gone, but asks about one address per
    network, so it does not see a route to one other host (10.10.20.2/32 through eth0).
    """
    lan = tuple(lan)
    refuse_conflicts((tunnel, *lan), ours=device)
    verify_routes(device, server, lan)
    log.debug("routes checked: no route leads around %s", device)


# What the kernel reports on a netlink socket (linux/rtnetlink.h; Python has no names for them):
# links, routes of every table, and policy rules. Addresses are left out: a new address brings
# a route with it, and that is reported.
_RTMGRP_LINK, _RTMGRP_IPV4_ROUTE, _RTMGRP_IPV4_RULE = 0x1, 0x40, 0x80
_NETLINK_MESSAGE_MAX = 65536  # a message that does not fit is cut off, and we do not read it anyway


class RouteWatch:
    """Notices that the routing of this machine changes while the VPN runs, and checks it then.

    The attack (TunnelVision, CVE-2024-3661): the DHCP server of a network that the machine joins
    hands out a route to part of our networks through its own gateway. It is as specific as ours
    or more, so private traffic leaves unencrypted and nobody sees it. check_routes() finds such
    a route, and the kernel reports a change of links, routes or policy rules within milliseconds
    (D33). A timer would leave seconds of plaintext, and run `ip` when nothing has happened. The
    links are included because `ip link set tun0 down` removes our routes without a message.

    The messages are only a wake-up and are never read: what counts is the table as it is now,
    and `ip` reads it. All that is waiting is read away first, so a burst of changes is one check,
    and messages that the kernel had to drop (ENOBUFS) are a change as well.

    Open it before the first check of the routes, so that nothing slips in between that check
    and the loop. Until start() it only reads the messages away.

    Known limit: a policy rule that sends one host elsewhere, but not the server or the first host
    of a network, is not found. Only root on this machine can add one.
    """

    def __init__(self) -> None:
        self._sock = _open_netlink()
        self._check: Callable[[], None] | None = None
        self._unprotected = ""  # the networks that the check is about, for the message

    def __enter__(self) -> Self:
        return self

    def __exit__(self, *exc: object) -> None:
        self._sock.close()

    def fileno(self) -> int:
        return self._sock.fileno()

    def start(
        self, device: str, server: IPv4Address, tunnel: IPv4Network, lan: Iterable[IPv4Network]
    ) -> None:
        """Check the routes now, and after every change from now on."""
        lan = tuple(lan)
        self._check = partial(check_routes, device, server, tunnel, lan)
        self._unprotected = ", ".join(str(network) for network in (tunnel, *lan))
        self._drain()  # what happened until now is part of the check, which reads the table
        self._check()
        log.info(
            "watching the routes of %s: one that leads around %s ends the client",
            self._unprotected,
            device,
        )

    def poll(self) -> None:
        """Call it when fileno() is readable. One check if the kernel has reported a change."""
        if self._drain() and self._check is not None:
            try:
                self._check()
            except RouteError as exc:
                raise RouteError(
                    f"{exc}. The VPN has stopped: traffic for {self._unprotected} "
                    "is not protected now"
                ) from exc

    def _drain(self) -> bool:
        """Read everything that is waiting. True if there was anything."""
        found = False
        while True:
            try:
                self._sock.recv(_NETLINK_MESSAGE_MAX)
            except BlockingIOError:
                return found
            except OSError as exc:
                if exc.errno != errno.ENOBUFS:
                    raise
            found = True  # a message, or the news that some were lost (ENOBUFS)


def _open_netlink() -> socket.socket:
    """A non-blocking netlink socket that gets the messages named above. No root is needed."""
    groups = _RTMGRP_LINK | _RTMGRP_IPV4_ROUTE | _RTMGRP_IPV4_RULE
    sock = None
    try:
        sock = socket.socket(
            socket.AF_NETLINK, socket.SOCK_RAW | socket.SOCK_NONBLOCK, socket.NETLINK_ROUTE
        )
        sock.bind((0, groups))
        return sock
    except OSError as exc:  # without the watch the VPN cannot promise anything: fail closed
        if sock is not None:
            sock.close()
        raise RouteError(
            f"cannot ask the kernel to report changes of the routes: {exc.strerror or exc}"
        ) from exc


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


def _devices(route: Route) -> set[str]:
    """The devices that a route leads to: one, one per next hop of a multipath route, and none
    for a blackhole."""
    if "dev" in route:
        return {route["dev"]}
    return {hop["dev"] for hop in route.get("nexthops", []) if "dev" in hop}


def _where(route: Route) -> str:
    """Where a route leads, for the message."""
    devices = sorted(_devices(route))
    return f"on {', '.join(devices)}" if devices else f"({route.get('type', 'without a device')})"
