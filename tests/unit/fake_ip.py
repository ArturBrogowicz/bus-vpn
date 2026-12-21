"""A stand-in for the program /usr/sbin/ip, so that routes.py can be tested without root.

It replaces `subprocess` inside busvpn.routes only (not the module itself, which other code
and other fixtures use) and answers the commands that routes.py sends, from a routing table and a
list of policy rules kept in the same JSON form that `ip -j -4 route show` and `ip -j -4 rule show`
print. The shapes of the entries below were copied from real output in the namespace lab and in a
private user namespace: a blackhole has no `dev`, a multipath route has its devices in `nexthops`,
a host route is printed without /32, a route of another table than main has a "table" and one of
the main table has none, and a rule has only the fields that it selects by.

Every call is recorded with its arguments and keyword arguments, so that a test can check the exact
command line, the time limit and the absence of a shell.

It also stands in for the netlink socket of routes.RouteWatch (FakeNetlink): every change of the
table, made by the client or by the test, is reported to the watch as the kernel would report it,
one message per change. The messages say nothing, as the watch does not read them.
"""

from __future__ import annotations

import errno
import json
import os
import select
import socket
import subprocess
from collections.abc import Callable
from ipaddress import IPv4Address, IPv4Interface, IPv4Network
from types import SimpleNamespace
from typing import Any

import pytest

from busvpn import routes

Route = dict[str, Any]
Rule = dict[str, Any]

# What the client in the lab has before the VPN starts.
DEFAULT_TABLE: list[Route] = [
    {"dst": "default", "gateway": "198.51.100.1", "dev": "eth0", "flags": []},
    {
        "dst": "198.51.100.0/24",
        "dev": "eth0",
        "protocol": "kernel",
        "scope": "link",
        "prefsrc": "198.51.100.2",
        "flags": [],
    },
]


# The rules that every machine has, as `ip -j -4 rule show` prints them.
DEFAULT_RULES: list[Rule] = [
    {"priority": 0, "src": "all", "table": "local"},
    {"priority": 32766, "src": "all", "table": "main"},
    {"priority": 32767, "src": "all", "table": "default"},
]


def done(argv: list[str], stdout: str = "", stderr: str = "", code: int = 0) -> Any:
    return subprocess.CompletedProcess(argv, code, stdout, stderr)


class FakeNetlink:
    """What RouteWatch uses of its socket: fileno(), recv() and close(). say() is a message from
    the kernel, lose() is the news that the kernel had to drop some (ENOBUFS)."""

    def __init__(self) -> None:
        self._reader, self._writer = socket.socketpair(socket.AF_UNIX, socket.SOCK_DGRAM)
        self._reader.setblocking(False)
        self._lost = False
        self.closed = False

    def fileno(self) -> int:
        return self._reader.fileno()

    def recv(self, size: int) -> bytes:
        if self._lost:  # the kernel reports the loss instead of a message, once
            self._lost = False
            self._reader.recv(size)
            raise OSError(errno.ENOBUFS, os.strerror(errno.ENOBUFS))
        return self._reader.recv(size)  # BlockingIOError when there is nothing, as for netlink

    def say(self, messages: int = 1) -> None:
        if not self.closed:
            for _ in range(messages):
                self._writer.send(b"x")

    def lose(self) -> None:
        """Messages were dropped: the next recv() fails with ENOBUFS and there is nothing else."""
        self._lost = True
        self.say()  # the descriptor is readable, as the real one is when it has an error to report

    def readable(self) -> bool:
        """Is there a message that nobody has read? A loop that does not read it would spin."""
        return bool(select.select([self._reader], [], [], 0)[0])

    def close(self) -> None:
        self.closed = True
        self._reader.close()
        self._writer.close()


class FakeIp:
    """The routing table of a machine and the `ip` that talks about it.

    table    the routes of all tables, as `ip -j -4 route show table all` prints them. The routes
             of the main table have no "table"; the kernel looks only in these and in the table
             local, as the standard rules say, so a route of table 100 changes no answer
    rules    the policy rules, as `ip -j -4 rule show` prints them. A rule here changes no answer
             of `route get`, like a real rule that selects by protocol, port, user or mark, or
             a range without the address that is asked about. To redirect that address, use policy
    policy   address -> device: where a policy rule sends this address, whatever the table says
    broken   subcommand ("route show", "route add", "route get", "rule show") -> an exception to
             raise or a finished process to return instead of the real answer
    calls    (argv, keyword arguments) of every call
    events   one line per call, and whatever else the test appends: the order of things
    after    subcommand ("route add") -> what happens in the kernel right after it succeeded
    netlink  the socket of the route watch, as long as there is one
    """

    def __init__(self, table: list[Route] | None = None) -> None:
        self.table: list[Route] = [dict(r) for r in (DEFAULT_TABLE if table is None else table)]
        self.rules: list[Rule] = [dict(r) for r in DEFAULT_RULES]
        self.policy: dict[str, str] = {}
        self.broken: dict[str, BaseException | subprocess.CompletedProcess[str]] = {}
        self.calls: list[tuple[list[str], dict[str, Any]]] = []
        self.events: list[str] = []
        self.after: dict[str, Callable[[], None]] = {}
        self.netlink: FakeNetlink | None = None

    def install(self, monkeypatch: pytest.MonkeyPatch) -> FakeIp:
        fake = SimpleNamespace(
            run=self.run,
            TimeoutExpired=subprocess.TimeoutExpired,
            DEVNULL=subprocess.DEVNULL,
        )
        monkeypatch.setattr(routes, "subprocess", fake)
        monkeypatch.setattr(routes, "_open_netlink", self._open_netlink)
        return self

    def _open_netlink(self) -> FakeNetlink:
        self.netlink = FakeNetlink()
        return self.netlink

    def reported(self, messages: int = 1) -> None:
        """The kernel tells every listener that something changed."""
        if self.netlink is not None:
            self.netlink.say(messages)

    # -- what happens on a machine while the VPN runs

    def appears(self, route: Route) -> None:
        """A route that somebody else adds, for example a DHCP client."""
        self.table.append(route)
        self.reported()

    def disappears(self, destination: str) -> None:
        self.table = [r for r in self.table if r.get("dst") != destination]
        self.reported()

    def rule_appears(self, rule: Rule) -> None:
        """`ip rule add`: the kernel keeps the rules in the order of their priority, and a rule
        of the same priority goes behind those that are there."""
        self.rules.append(rule)
        self.rules.sort(key=lambda r: r["priority"])
        self.reported()

    def rule_disappears(self, rule: Rule) -> None:
        self.rules.remove(rule)
        self.reported()

    # -- what the kernel does with a device

    def device_up(self, name: str, address: IPv4Interface) -> None:
        """What the kernel adds for the address of a new device: the route of the network in the
        main table, and in the table local the address itself and the broadcast address."""
        kernel = {"dev": name, "protocol": "kernel", "prefsrc": str(address.ip), "flags": []}
        self.table += [
            {"dst": str(address.network), "scope": "link", **kernel},
            {"type": "local", "dst": str(address.ip), "table": "local", "scope": "host", **kernel},
            {
                "type": "broadcast",
                "dst": str(address.network.broadcast_address),
                "table": "local",
                "scope": "link",
                **kernel,
            },
        ]
        self.reported()

    def device_down(self, name: str) -> None:
        """The kernel removes every route of a device that goes away."""
        self.table = [r for r in self.table if r.get("dev") != name]
        self.reported()

    def routes_of(self, device: str) -> list[str]:
        """The routes of the main table that lead to the device."""
        return [r["dst"] for r in self.table if r.get("dev") == device and "table" not in r]

    # -- the program

    def run(self, argv: list[str], **kwargs: Any) -> Any:
        self.calls.append((list(argv), kwargs))
        self.events.append(" ".join(argv))
        words = [w for w in argv[1:] if w not in ("-j", "-4")]
        command = " ".join(words[:2])
        if command in self.broken:
            outcome = self.broken[command]
            if isinstance(outcome, BaseException):
                raise outcome
            return outcome
        if command == "route show":
            return self._show(argv, words[2:])
        if command == "rule show":
            return done(argv, json.dumps(self.rules))
        if command == "route add":
            outcome = self._add(argv, words[2:])
            self.reported()
            if outcome.returncode == 0 and command in self.after:
                self.after[command]()
            return outcome
        if command == "route get":
            outcome = self._get(argv, words[2])
            if outcome.returncode == 0 and command in self.after:
                self.after[command]()
            return outcome
        raise AssertionError(f"routes.py sent a command that it must not send: {argv}")

    def _show(self, argv: list[str], rest: list[str]) -> Any:
        if rest == ["table", "all"]:
            return done(argv, json.dumps(self.table))
        assert rest == [], f"routes.py sent a `route show` that this fake does not know: {argv}"
        return done(argv, json.dumps([r for r in self.table if "table" not in r]))  # main only

    def _add(self, argv: list[str], rest: list[str]) -> Any:
        network, keyword, device = rest
        assert keyword == "dev"
        if any(r.get("dst") == network for r in self.table):
            return done(argv, stderr="RTNETLINK answers: File exists\n", code=2)
        self.table.append({"dst": network, "dev": device, "scope": "link", "flags": []})
        return done(argv)

    def _get(self, argv: list[str], address: str) -> Any:
        if address in self.policy:
            device = self.policy[address]
        else:
            best = self._best(IPv4Address(address))
            if best is None:
                return done(argv, stderr="RTNETLINK answers: Network is unreachable\n", code=2)
            if "dev" not in best:  # blackhole, as the kernel answers
                return done(argv, stderr="RTNETLINK answers: Invalid argument\n", code=2)
            device = best["dev"]
        entry = {"dst": address, "dev": device, "flags": [], "uid": 0, "cache": []}
        return done(argv, json.dumps([entry]))

    def _best(self, address: IPv4Address) -> Route | None:
        """The route with the longest prefix that contains the address, in the tables that the
        standard rules reach: local first, and then main."""
        for table in ("local", "main"):
            found = [
                r for r in self.table if r.get("table", "main") == table and address in _network(r)
            ]
            if found:
                return max(found, key=lambda r: _network(r).prefixlen)
        return None


def _network(route: Route) -> IPv4Network:
    return IPv4Network("0.0.0.0/0" if route["dst"] == "default" else route["dst"])
