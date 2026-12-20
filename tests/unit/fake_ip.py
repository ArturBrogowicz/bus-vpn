"""A stand-in for the program /usr/sbin/ip, so that routes.py can be tested without root.

It replaces `subprocess` inside busvpn.routes only (not the module itself, which other code
and other fixtures use) and answers the three commands that routes.py sends, from a routing table
kept in the same JSON form that `ip -j -4 route show` prints. The shapes of the entries below were
copied from real output in the namespace lab: a blackhole has no `dev`, a multipath route has its
devices in `nexthops`, and a host route is printed without /32.

Every call is recorded with its arguments and keyword arguments, so that a test can check the exact
command line, the time limit and the absence of a shell.
"""

from __future__ import annotations

import json
import subprocess
from ipaddress import IPv4Address, IPv4Interface, IPv4Network
from types import SimpleNamespace
from typing import Any

import pytest

from busvpn import routes

Route = dict[str, Any]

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


def done(argv: list[str], stdout: str = "", stderr: str = "", code: int = 0) -> Any:
    return subprocess.CompletedProcess(argv, code, stdout, stderr)


class FakeIp:
    """The routing table of a machine and the `ip` that talks about it.

    table    the routes, as `ip -j -4 route show` prints them
    policy   address -> device: where a policy rule sends this address, whatever the table says
    broken   subcommand ("route show", "route add", "route get") -> an exception to raise or a
             finished process to return instead of the real answer
    calls    (argv, keyword arguments) of every call
    events   one line per call, and whatever else the test appends: the order of things
    """

    def __init__(self, table: list[Route] | None = None) -> None:
        self.table: list[Route] = [dict(r) for r in (DEFAULT_TABLE if table is None else table)]
        self.policy: dict[str, str] = {}
        self.broken: dict[str, BaseException | subprocess.CompletedProcess[str]] = {}
        self.calls: list[tuple[list[str], dict[str, Any]]] = []
        self.events: list[str] = []

    def install(self, monkeypatch: pytest.MonkeyPatch) -> FakeIp:
        fake = SimpleNamespace(
            run=self.run,
            TimeoutExpired=subprocess.TimeoutExpired,
            DEVNULL=subprocess.DEVNULL,
        )
        monkeypatch.setattr(routes, "subprocess", fake)
        return self

    # -- what the kernel does with a device

    def device_up(self, name: str, address: IPv4Interface) -> None:
        """The kernel's route for the address of a new device, as in `ip route`."""
        self.table.append(
            {
                "dst": str(address.network),
                "dev": name,
                "protocol": "kernel",
                "scope": "link",
                "prefsrc": str(address.ip),
                "flags": [],
            }
        )

    def device_down(self, name: str) -> None:
        """The kernel removes every route of a device that goes away."""
        self.table = [r for r in self.table if r.get("dev") != name]

    def routes_of(self, device: str) -> list[str]:
        return [r["dst"] for r in self.table if r.get("dev") == device]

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
            return done(argv, json.dumps(self.table))
        if command == "route add":
            return self._add(argv, words[2:])
        if command == "route get":
            return self._get(argv, words[2])
        raise AssertionError(f"routes.py sent a command that it must not send: {argv}")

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
        """The route with the longest prefix that contains the address."""
        found = [r for r in self.table if address in _network(r)]
        return max(found, key=lambda r: _network(r).prefixlen, default=None)


def _network(route: Route) -> IPv4Network:
    return IPv4Network("0.0.0.0/0" if route["dst"] == "default" else route["dst"])
