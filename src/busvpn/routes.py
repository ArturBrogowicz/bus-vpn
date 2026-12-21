"""The client's routes: the private networks go into the tunnel, everything else stays as it is.

This is the routing table of slide 16, set with the command of the slide:

    ip route add 10.10.20.0/24 dev tun0

What keeps the split tunnel (R7) honest:

* Routes are added, never replaced, and the default route is not touched.
* Before the device exists we refuse to start if a route of this machine, in any table, leads to
  a part of our networks. Part of the private traffic would then leave unencrypted and nobody
  would notice.
* After adding, the kernel is asked where packets really go. A policy rule or the VPN of somebody
  else could send them elsewhere than the table says.
* While the client runs, RouteWatch checks all of this again whenever the kernel reports a change
  (D33), and it ends the client when the policy rules are not the ones of the start. A route or
  a rule that is injected later is as dangerous as one that was there at the start.
* Asking the kernel is not enough for rules: `ip route get ADDRESS` shows a rule only if its
  selector matches that one address. A rule for a protocol, a port, a user, a mark, or for a range
  of addresses without the first host sends traffic around the VPN and the answer does not show
  it. So the rules are compared, not interpreted: any difference from the start ends the client.
* There is no code that removes the routes. A route with `dev tun0` belongs to the device: the
  kernel deletes it together with tun0, also when the process is killed (SIGKILL, checked in the
  lab). So nothing can be left behind, and a reconnect (T14) keeps the routes by keeping the
  device.

Known limit: the policy rules that exist when the client starts are trusted, and so is where
they lead. If one of them sends traffic to a table with a wide route (a default route) through
another device, private traffic leaves unencrypted and the client does not notice, because it does
not evaluate rules. It says so in a WARNING at the start, which names those rules. What it does
find: a rule that is added, removed or changed, and a route to a part of our networks in any table.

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
Rule = dict[str, Any]  # one entry of the JSON that `ip -j rule` prints

# The rules that every machine has: the kernel looks in the table local, then main, then default.
# Any other rule was added by somebody, and it selects traffic that this client does not follow.
_STANDARD_RULES: tuple[Rule, ...] = (
    {"priority": 0, "src": "all", "table": "local"},
    {"priority": 32766, "src": "all", "table": "main"},
    {"priority": 32767, "src": "all", "table": "default"},
)
_RULES_NAMED = 3  # the message about a change names this many rules and counts the others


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
    conflict, because ours is more specific.

    The routes of every table are read. A route in table 100 does nothing until a rule sends
    traffic there, but a rule can select by protocol, port or user, and then no question to the
    kernel shows it (D33). So a route to our networks that leads elsewhere is refused in whatever
    table it is.

    `ours` is the device of the VPN, once it exists: a route that leads only there is ours, also
    the kernel's own entries in the table local for the address of the device (local, broadcast).
    A route without a device (blackhole, unreachable, prohibit) is never ours: fail closed.
    """
    existing = _json("route", "show", "table", "all")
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


def refuse_rule_changes(before: list[Rule]) -> None:
    """Raise RouteError if the policy rules of this machine are not the rules `before`.

    Added, removed, changed (which `ip` does as removed and added) or in another order: all of it
    is a difference. A rule can select traffic by protocol, port, user, mark or a range of
    addresses, and then the kernel's answer for one address (verify_routes()) does not show where
    the rest goes. Working out where a rule sends traffic would mean copying the routing of the
    kernel, so the rules are not interpreted, only compared.
    """
    now = _json("rule", "show")
    if now == before:
        return
    removed = _missing(before, now)
    added = _missing(now, before)
    changes = []
    if removed:
        changes.append(f"a policy rule was removed: {_rules_text(removed)}")
    if added:
        changes.append(f"a policy rule was added: {_rules_text(added)}")
    if not changes:  # the same rules, but one of the same priority is now looked at first
        changes.append("the order of the policy rules changed")
    raise RouteError(f"{'; '.join(changes)}, which could send traffic around the VPN, unencrypted")


def check_routes(
    device: str,
    server: IPv4Address,
    tunnel: IPv4Network,
    lan: Iterable[IPv4Network],
    rules: list[Rule],
) -> None:
    """What must be true as long as the VPN runs; raises RouteError if it is not.

    The policy rules are the `rules` of the start. No route of any table leads to a part of our
    networks except through `device`, and the kernel sends the server and the first host of each
    network of the LAN through it. All three are needed. refuse_rule_changes() sees a rule that
    selects by something else than an address. verify_routes() sees a rule that redirects the
    first host, or our route gone, but asks about one address per network, so it does not see a
    route to one other host (10.10.20.2/32 through eth0), which refuse_conflicts() reads.
    """
    lan = tuple(lan)
    refuse_rule_changes(rules)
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

    The policy rules are the other half. A rule that selects by protocol, port, user, mark, or by
    a range of addresses that leaves out the first host of a network sends traffic around the VPN,
    and no question to the kernel shows it. So the rules that exist when the client starts are
    kept, and any difference from them ends the client. Anybody with CAP_NET_ADMIN can add a rule:
    NetworkManager, Docker, another VPN, not only an attacker.

    The messages are only a wake-up and are never read: what counts is the table as it is now,
    and `ip` reads it. All that is waiting is read away first, so a burst of changes is one check,
    and messages that the kernel had to drop (ENOBUFS) are a change as well.

    Open it before the first check of the routes, so that nothing slips in between that check
    and the loop. The rules are read right after the socket is open, and not at start(): the
    login in between takes seconds, and a rule that is added then must be a difference and not
    part of the start. Until start() it only reads the messages away.

    Known limit: the policy rules that exist when the client starts are trusted, and so is where
    they lead. If one of them sends traffic to a table with a wide route (a default route)
    through another device, private traffic leaves unencrypted and the client does not notice,
    because it does not evaluate rules. start() says so in a WARNING that names those rules.
    What it does find: a rule that is added, removed or changed, and a route to a part of our
    networks in any table.
    """

    def __init__(self) -> None:
        self._sock = _open_netlink()
        try:
            # After the socket: a change from here on is reported, so none can fall between the two.
            self._rules = _json("rule", "show")
        except RouteError:
            self._sock.close()
            raise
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
        self._check = partial(check_routes, device, server, tunnel, lan, self._rules)
        self._unprotected = ", ".join(str(network) for network in (tunnel, *lan))
        # Before the check: if the check refuses the start, the log names the rules that exist,
        # and one of them is the likely cause.
        self._warn_about_rules()
        self._drain()  # what happened until now is part of the check, which reads the table
        self._check()
        log.info(
            "watching the routes of %s: one that leads around %s ends the client",
            self._unprotected,
            device,
        )

    def _warn_about_rules(self) -> None:
        others = [rule for rule in self._rules if rule not in _STANDARD_RULES]
        if others:
            log.warning(
                "this machine has policy rules besides local, main and default: %s. The client "
                "ends when the rules change, but it does not check where the traffic that they "
                "select goes",
                _rules_text(others, shown=len(others)),  # all of them: they are what is not checked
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
    """Where a route leads, for the message. The main table is not named: it is the usual one."""
    devices = sorted(_devices(route))
    where = f"on {', '.join(devices)}" if devices else f"({route.get('type', 'without a device')})"
    return f"{where} in table {route['table']}" if "table" in route else where


def _missing(rules: list[Rule], others: list[Rule]) -> list[Rule]:
    """The rules that `others` does not have. A rule that is there twice counts twice."""
    rest = list(others)
    missing = []
    for rule in rules:
        if rule in rest:
            rest.remove(rule)
        else:
            missing.append(rule)
    return missing


def _rules_text(rules: list[Rule], shown: int = _RULES_NAMED) -> str:
    """The first `shown` rules in words, and the number of the others. A flood of rules that
    appear while the client runs, which is one way to attack, does not become a flood of text."""
    text = "; ".join(_rule_text(rule) for rule in rules[:shown])
    others = len(rules) - shown
    return f"{text} (and {others} more)" if others > 0 else text


_RULE_WORDS = {"priority": "pref", "src": "from", "dst": "to", "table": "lookup"}


def _rule_text(rule: Rule) -> str:
    """A rule in the words of `ip rule add`: pref 100 to 10.10.20.2/31 ipproto icmp lookup 100.

    Every field that `ip` printed is in it, also one that this program does not know: such a
    field is `name value`. "from all" is left out, as it selects nothing.
    """
    words = []
    for key, value in rule.items():
        if key in ("srclen", "dstlen") or (key == "src" and value == "all"):
            continue  # the length is printed with the address, and "all" is no selector
        if key in ("src", "dst") and f"{key}len" in rule:
            value = f"{value}/{rule[f'{key}len']}"
        if value is None:  # `not`: a flag
            words.append(key)
        elif key == "action":  # blackhole, prohibit, unreachable: `ip` takes the word as it is
            words.append(str(value))
        else:
            words.append(f"{_RULE_WORDS.get(key, key)} {value}")
    return " ".join(words)
