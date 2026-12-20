"""Unit tests of busvpn.routes. No root: `ip` is replaced by fake_ip.FakeIp, which keeps a routing
table and answers the three commands that routes.py sends, and in section 3 by small shell scripts
that behave like an `ip` that is missing, fails, hangs or prints nonsense.

Sections: 1 the commands that are sent, 2 conflicts, 3 an `ip` that does not work, 4 adding,
5 asking the kernel, 6 the table before and after, 7 checking while the VPN runs, and the watch.
"""

from __future__ import annotations

import errno
import os
import subprocess
import time
from collections.abc import Callable, Iterator
from ipaddress import IPv4Address, IPv4Interface, IPv4Network
from pathlib import Path

import pytest
from fake_ip import DEFAULT_TABLE, FakeIp, Route, done

from busvpn import routes
from busvpn.routes import RouteError

LAN = IPv4Network("10.10.20.0/24")
TUNNEL = IPv4Network("10.10.10.0/24")
SERVER = IPv4Address("10.10.10.1")
IP = "/usr/sbin/ip"


def net(*texts: str) -> list[IPv4Network]:
    return [IPv4Network(text) for text in texts]


@pytest.fixture
def ip(monkeypatch: pytest.MonkeyPatch) -> FakeIp:
    return FakeIp().install(monkeypatch)


def with_routes(*extra: Route) -> FakeIp:
    return FakeIp([*DEFAULT_TABLE, *extra])


# ---- 1. the commands that are sent -----------------------------------------------------------


def test_the_routes_of_the_machine_are_read_as_json_with_the_absolute_path(ip: FakeIp) -> None:
    routes.refuse_conflicts([LAN])
    assert [argv for argv, _ in ip.calls] == [[IP, "-j", "-4", "route", "show"]]


def test_a_route_is_added_with_the_command_of_the_slide(ip: FakeIp) -> None:
    routes.add_routes("tun0", net("10.10.20.0/24", "10.20.0.0/16"))
    assert [argv for argv, _ in ip.calls] == [
        [IP, "route", "add", "10.10.20.0/24", "dev", "tun0"],
        [IP, "route", "add", "10.20.0.0/16", "dev", "tun0"],
    ]


def test_the_kernel_is_asked_about_the_server_and_the_first_host_of_each_network(
    ip: FakeIp,
) -> None:
    ip.policy = {"10.10.10.1": "tun0", "10.10.20.1": "tun0", "10.20.0.1": "tun0"}
    routes.verify_routes("tun0", SERVER, net("10.10.20.0/24", "10.20.0.0/16"))
    assert [argv for argv, _ in ip.calls] == [
        [IP, "-j", "-4", "route", "get", "10.10.10.1"],
        [IP, "-j", "-4", "route", "get", "10.10.20.1"],
        [IP, "-j", "-4", "route", "get", "10.20.0.1"],
    ]


@pytest.mark.parametrize(
    ("network", "asked"), [("10.10.20.7/32", "10.10.20.7"), ("10.10.20.6/31", "10.10.20.6")]
)
def test_a_network_of_one_or_two_addresses_is_asked_about_an_address_that_it_has(
    ip: FakeIp, network: str, asked: str
) -> None:
    ip.policy = {"10.10.10.1": "tun0", asked: "tun0"}
    routes.verify_routes("tun0", SERVER, net(network))
    assert [argv[-1] for argv, _ in ip.calls] == ["10.10.10.1", asked]


def run_all_three(ip: FakeIp) -> None:
    ip.policy = {"10.10.10.1": "tun0", "10.10.20.1": "tun0"}
    routes.refuse_conflicts([LAN])
    routes.add_routes("tun0", [LAN])
    routes.verify_routes("tun0", SERVER, [LAN])


def test_every_call_has_a_time_limit_a_list_of_arguments_an_absolute_path_and_no_shell(
    ip: FakeIp,
) -> None:
    run_all_three(ip)
    assert len(ip.calls) == 4  # show, add, get the server, get the LAN
    for argv, kwargs in ip.calls:
        assert isinstance(argv, list) and argv[0] == IP and os.path.isabs(argv[0])
        assert kwargs["timeout"] == routes.TIMEOUT and 0 < routes.TIMEOUT <= 30
        assert not kwargs.get("shell")
        assert kwargs["stdin"] == subprocess.DEVNULL  # ip never waits for a terminal


def test_nothing_but_show_add_and_get_is_ever_sent(ip: FakeIp) -> None:
    # The default route and every other existing route stay as they are: no replace, change,
    # delete or flush, and no `default` anywhere in a command.
    run_all_three(ip)
    words = {word for argv, _ in ip.calls for word in argv}
    assert words.isdisjoint({"replace", "change", "del", "delete", "flush", "default", "append"})


# ---- 2. conflicts ----------------------------------------------------------------------------

# A route that exists before the VPN starts, as `ip -j -4 route show` prints it.
SAME_NETWORK = {"dst": "10.10.20.0/24", "dev": "dummy0", "protocol": "kernel", "scope": "link"}
PART_OF_IT = {"dst": "10.10.20.128/25", "gateway": "198.51.100.1", "dev": "eth0", "flags": []}
ONE_HOST = {"dst": "10.10.20.5", "dev": "eth0", "scope": "link", "flags": []}  # no /32 printed
BLACKHOLE = {"type": "blackhole", "dst": "10.10.20.128/25", "flags": []}
UNREACHABLE = {"type": "unreachable", "dst": "10.10.20.0/24", "flags": []}
MULTIPATH = {
    "dst": "10.10.20.0/25",
    "flags": [],
    "nexthops": [
        {"gateway": "198.51.100.1", "dev": "eth0", "weight": 1, "flags": []},
        {"gateway": "192.0.2.1", "dev": "eth1", "weight": 1, "flags": []},
    ],
}


@pytest.mark.parametrize(
    ("route", "destination", "where"),
    [
        (SAME_NETWORK, "10.10.20.0/24", "on dummy0"),
        (PART_OF_IT, "10.10.20.128/25", "on eth0"),
        (ONE_HOST, "10.10.20.5/32", "on eth0"),
        (BLACKHOLE, "10.10.20.128/25", "(blackhole)"),
        (UNREACHABLE, "10.10.20.0/24", "(unreachable)"),
        (MULTIPATH, "10.10.20.0/25", "on eth0, eth1"),
    ],
    ids=["same network", "a part", "one host", "blackhole", "unreachable", "multipath"],
)
def test_a_route_to_the_network_or_a_part_of_it_is_refused_with_network_route_and_device(
    route: Route, destination: str, where: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    fake = with_routes(route).install(monkeypatch)
    with pytest.raises(RouteError) as info:
        routes.refuse_conflicts([LAN])
    assert str(info.value) == (
        f"cannot route 10.10.20.0/24 into the tunnel: this machine already has a route to "
        f"{destination} {where}, which could send traffic for 10.10.20.0/24 around the VPN, "
        "unencrypted"
    )
    assert [argv[1:] for argv, _ in fake.calls] == [["-j", "-4", "route", "show"]]  # read only


@pytest.mark.parametrize(
    "route",
    [
        {"dst": "10.0.0.0/8", "dev": "eth0", "flags": []},  # wider: ours is more specific
        {"dst": "10.10.0.0/16", "dev": "eth0", "flags": []},
        {"dst": "10.10.21.0/24", "dev": "eth0", "flags": []},  # the next network
        {"dst": "10.10.2.0/24", "dev": "eth0", "flags": []},  # the same digits, another network
        {"dst": "10.10.200.0/24", "dev": "eth0", "flags": []},
        {"dst": "192.168.1.0/24", "dev": "eth0", "flags": []},
        {"type": "blackhole", "dst": "10.0.0.0/8", "flags": []},
    ],
    ids=["/8", "/16", "next /24", "10.10.2.0/24", "10.10.200.0/24", "unrelated", "wide blackhole"],
)
def test_a_route_that_does_not_reach_into_the_network_is_no_conflict(
    route: Route, monkeypatch: pytest.MonkeyPatch
) -> None:
    with_routes(route).install(monkeypatch)
    routes.refuse_conflicts([LAN])


def test_the_default_route_alone_is_no_conflict_although_it_covers_the_network(ip: FakeIp) -> None:
    assert [r["dst"] for r in ip.table] == ["default", "198.51.100.0/24"]
    routes.refuse_conflicts([LAN, TUNNEL])


def test_of_several_networks_only_the_conflicting_one_is_named(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    with_routes({"dst": "10.30.4.0/24", "dev": "eth0", "flags": []}).install(monkeypatch)
    with pytest.raises(RouteError) as info:
        routes.refuse_conflicts(
            net("10.10.20.0/24", "10.20.0.0/16", "10.30.0.0/16", "10.40.0.0/16")
        )
    assert str(info.value).startswith("cannot route 10.30.0.0/16 into the tunnel")
    assert "10.30.4.0/24 on eth0" in str(info.value)
    assert "10.20.0.0/16" not in str(info.value)


def test_the_tunnel_network_is_checked_like_any_other(monkeypatch: pytest.MonkeyPatch) -> None:
    with_routes({"dst": "10.10.10.128/25", "dev": "eth0", "flags": []}).install(monkeypatch)
    with pytest.raises(RouteError, match="cannot route 10.10.10.0/24 into the tunnel"):
        routes.refuse_conflicts([TUNNEL, LAN])


def test_a_route_that_cannot_be_read_is_an_error_and_not_a_conflict_that_is_overlooked(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    with_routes({"dst": "banana", "dev": "eth0"}).install(monkeypatch)
    with pytest.raises(RouteError, match="cannot read the destination of the route"):
        routes.refuse_conflicts([LAN])


@pytest.mark.parametrize("entry", [{"dev": "eth0"}, {"dst": None}, {"dst": 5}])
def test_a_route_without_a_usable_destination_is_an_error(
    entry: Route, monkeypatch: pytest.MonkeyPatch
) -> None:
    with_routes(entry).install(monkeypatch)
    with pytest.raises(RouteError, match="cannot read the destination"):
        routes.refuse_conflicts([LAN])


# ---- 3. an `ip` that does not work -----------------------------------------------------------
#
# Here the real subprocess is used, with a script in place of /usr/sbin/ip, so that the handling of
# a missing file, an exit code, a time-out and output on stderr is tested as it runs.


def script(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, body: str) -> Path:
    path = tmp_path / "ip"
    path.write_text(f"#!/bin/sh\n{body}\n")
    path.chmod(0o755)
    monkeypatch.setattr(routes, "IP", str(path))
    return path


def test_an_ip_that_prints_json_works_through_a_real_process(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    script(tmp_path, monkeypatch, 'echo \'[{"dst":"default","dev":"eth0","flags":[]}]\'')
    routes.refuse_conflicts([LAN])


def test_an_ip_that_is_missing_is_named_with_the_package_to_install(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(routes, "IP", str(tmp_path / "nowhere" / "ip"))
    with pytest.raises(
        RouteError, match=r"nowhere/ip does not exist. Install the package iproute2"
    ):
        routes.refuse_conflicts([LAN])


def test_an_ip_that_cannot_be_started_is_reported(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    script(tmp_path, monkeypatch, "true").chmod(0o644)
    with pytest.raises(RouteError, match=r"cannot run .*/ip: Permission denied"):
        routes.refuse_conflicts([LAN])


def test_an_ip_that_fails_is_reported_with_its_command_and_its_message(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    path = script(
        tmp_path, monkeypatch, 'echo "RTNETLINK answers: Operation not permitted" >&2; exit 2'
    )
    with pytest.raises(RouteError) as info:
        routes.add_routes("tun0", [LAN])
    assert str(info.value) == (
        f"'{path} route add 10.10.20.0/24 dev tun0' failed: "
        "RTNETLINK answers: Operation not permitted"
    )


def test_an_ip_that_fails_without_a_message_is_reported_with_its_exit_code(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    script(tmp_path, monkeypatch, "exit 7")
    with pytest.raises(RouteError, match="failed: exit code 7"):
        routes.refuse_conflicts([LAN])


def test_an_ip_that_hangs_is_ended_after_the_time_limit_and_does_not_stay_running(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    pid_file = tmp_path / "pid"
    script(tmp_path, monkeypatch, f"echo $$ > {pid_file}\nexec sleep 30")  # exec: one process
    monkeypatch.setattr(routes, "TIMEOUT", 0.3)
    started = time.monotonic()
    with pytest.raises(RouteError, match=r"route show' did not finish within 0.3 s"):
        routes.refuse_conflicts([LAN])
    assert time.monotonic() - started < 5
    with pytest.raises(ProcessLookupError):  # killed and collected by subprocess.run
        os.kill(int(pid_file.read_text()), 0)


@pytest.mark.parametrize(
    "output", ["", "no routes here", "<html>", '{"dst": "default"}', "[1, 2]", '["x"]']
)
def test_output_that_is_not_a_json_list_of_routes_is_an_error_and_not_an_empty_table(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, output: str
) -> None:
    script(tmp_path, monkeypatch, f"cat <<'EOF'\n{output}\nEOF")
    with pytest.raises(RouteError, match="did not print the JSON that we expect"):
        routes.refuse_conflicts([LAN])


def test_a_failure_of_ip_in_each_of_the_three_steps_is_a_route_error(ip: FakeIp) -> None:
    for command, step in [
        ("route show", lambda: routes.refuse_conflicts([LAN])),
        ("route add", lambda: routes.add_routes("tun0", [LAN])),
        ("route get", lambda: routes.verify_routes("tun0", SERVER, [LAN])),
    ]:
        ip.broken = {command: done([IP], stderr="boom\n", code=1)}
        with pytest.raises(RouteError, match=f"{command}.* failed: boom"):
            step()


# ---- 4. adding -------------------------------------------------------------------------------


def test_adding_a_route_that_exists_fails_and_changes_nothing(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    fake = with_routes(SAME_NETWORK).install(monkeypatch)
    before = [dict(r) for r in fake.table]
    with pytest.raises(RouteError, match="route add 10.10.20.0/24 dev tun0' failed: .*File exists"):
        routes.add_routes("tun0", [LAN, IPv4Network("10.20.0.0/16")])
    assert (
        fake.table == before
    )  # `add` does not replace what is there, and stops at the first error
    assert len(fake.calls) == 1


# ---- 5. asking the kernel --------------------------------------------------------------------


def kernel_with_routes(monkeypatch: pytest.MonkeyPatch, *extra: Route) -> FakeIp:
    """The table of the lab client with tun0 up and our route for the LAN added."""
    fake = with_routes(*extra).install(monkeypatch)
    fake.device_up("tun0", IPv4Interface("10.10.10.2/24"))
    routes.add_routes("tun0", [LAN])
    fake.calls.clear()
    return fake


def test_routes_that_work_are_confirmed_and_the_kernel_is_asked_for_every_address(
    monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
    caplog.set_level("DEBUG", logger="busvpn")
    fake = kernel_with_routes(monkeypatch)
    caplog.clear()
    routes.verify_routes("tun0", SERVER, [LAN])
    assert [argv[-1] for argv, _ in fake.calls] == ["10.10.10.1", "10.10.20.1"]
    assert caplog.records == []  # it asks, and says nothing: check_routes() has the one line


def test_a_wider_route_of_the_machine_does_not_take_the_traffic_away(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    # 10.0.0.0/8 through eth0 exists before the VPN starts: ours is more specific, so it wins.
    fake = with_routes({"dst": "10.0.0.0/8", "dev": "eth0", "flags": []}).install(monkeypatch)
    routes.refuse_conflicts([TUNNEL, LAN])  # it is no conflict
    fake.device_up("tun0", IPv4Interface("10.10.10.2/24"))
    with pytest.raises(RouteError, match="packets for 10.10.20.1 through eth0"):
        routes.verify_routes("tun0", SERVER, [LAN])  # without our route the /8 takes the traffic
    routes.add_routes("tun0", [LAN])
    routes.verify_routes("tun0", SERVER, [LAN])  # with it, the longer prefix wins


def test_routes_that_we_did_not_add_are_noticed(monkeypatch: pytest.MonkeyPatch) -> None:
    fake = with_routes().install(monkeypatch)  # tun0 is up, but the LAN route was never added
    fake.device_up("tun0", IPv4Interface("10.10.10.2/24"))
    with pytest.raises(RouteError) as info:
        routes.verify_routes("tun0", SERVER, [LAN])
    assert str(info.value) == (
        "the kernel would send packets for 10.10.20.1 through eth0, not through tun0: "
        "a policy rule or another VPN overrides our route, or our route is gone"
    )


@pytest.mark.parametrize(
    ("address", "named"), [("10.10.10.1", "10.10.10.1"), ("10.10.20.1", "10.10.20.1")]
)
def test_a_policy_rule_that_sends_the_server_or_a_network_elsewhere_is_noticed(
    monkeypatch: pytest.MonkeyPatch, address: str, named: str
) -> None:
    fake = kernel_with_routes(monkeypatch)
    fake.policy = {"10.10.10.1": "tun0", "10.10.20.1": "tun0", address: "wg0"}
    with pytest.raises(RouteError) as info:
        routes.verify_routes("tun0", SERVER, [LAN])
    assert f"packets for {named} through wg0, not through tun0" in str(info.value)


def test_of_several_networks_the_one_that_goes_elsewhere_is_named(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    fake = kernel_with_routes(monkeypatch)
    routes.add_routes("tun0", net("10.20.0.0/16", "10.30.0.0/16"))
    fake.policy = {"10.30.0.1": "eth0"}
    with pytest.raises(RouteError, match="packets for 10.30.0.1 through eth0"):
        routes.verify_routes("tun0", SERVER, [LAN, *net("10.20.0.0/16", "10.30.0.0/16")])


def test_an_answer_without_a_device_is_an_error(monkeypatch: pytest.MonkeyPatch) -> None:
    fake = kernel_with_routes(monkeypatch)
    fake.broken = {"route get": done([IP], '[{"dst": "10.10.10.1", "flags": []}]')}
    with pytest.raises(
        RouteError, match="packets for 10.10.10.1 through no device, not through tun0"
    ):
        routes.verify_routes("tun0", SERVER, [LAN])


def test_an_address_that_has_no_route_at_all_is_reported_with_the_kernels_words(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    fake = FakeIp([]).install(monkeypatch)  # no default route either
    with pytest.raises(RouteError, match="route get 10.10.10.1' failed: .*Network is unreachable"):
        routes.verify_routes("tun0", SERVER, [LAN])
    assert len(fake.calls) == 1


# ---- 6. the table before and after -----------------------------------------------------------


def test_the_only_change_to_the_table_is_our_route_and_it_goes_with_the_device(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    fake = with_routes({"dst": "192.168.1.0/24", "dev": "eth1", "flags": []}).install(monkeypatch)
    fake.policy = {"10.10.10.1": "tun0", "10.10.20.1": "tun0"}
    before = [dict(r) for r in fake.table]

    routes.refuse_conflicts([TUNNEL, LAN])
    fake.device_up("tun0", IPv4Interface("10.10.10.2/24"))  # what the kernel does for the device
    routes.add_routes("tun0", [LAN])
    routes.verify_routes("tun0", SERVER, [LAN])

    assert fake.routes_of("tun0") == ["10.10.10.0/24", "10.10.20.0/24"]
    assert [r for r in fake.table if r not in before and r.get("dev") != "tun0"] == []
    assert [r for r in before if r not in fake.table] == []  # nothing that was there is gone

    fake.device_down("tun0")
    assert fake.table == before


# ---- 7. checking the routes while the VPN runs, and the watch that asks for it -----------------
#
# The kernel is FakeIp: it keeps the table and reports every change on a fake netlink socket.

OUR_NETWORKS = "10.10.10.0/24, 10.10.20.0/24"
STOPPED = f"The VPN has stopped: traffic for {OUR_NETWORKS} is not protected now"
HOST_ROUTE: Route = {"dst": "10.10.20.2", "gateway": "198.51.100.1", "dev": "eth0", "flags": []}
SAME_AS_OURS: Route = {
    "dst": "10.10.20.0/24",
    "gateway": "198.51.100.1",
    "dev": "eth0",
    "flags": [],
}


def tunnel_is_up(monkeypatch: pytest.MonkeyPatch, *extra: Route) -> FakeIp:
    """The lab client with the VPN running: tun0, its two routes, and `extra` routes of the
    machine. Calls and events so far are forgotten."""
    fake = kernel_with_routes(monkeypatch, *extra)
    fake.calls.clear()
    return fake


@pytest.fixture
def watches() -> Iterator[Callable[[], routes.RouteWatch]]:
    """open() -> a RouteWatch on the fake netlink socket, closed at the end of the test."""
    opened: list[routes.RouteWatch] = []

    def open_one() -> routes.RouteWatch:
        opened.append(routes.RouteWatch())
        return opened[-1]

    yield open_one
    for watch in opened:
        watch.__exit__()


def started(fake: FakeIp, open_watch: Callable[[], routes.RouteWatch]) -> routes.RouteWatch:
    watch = open_watch()
    watch.start("tun0", SERVER, TUNNEL, [LAN])
    fake.calls.clear()
    return watch


def check_commands(fake: FakeIp) -> list[str]:
    """What the checks sent, one word each: show, or the address that was asked about."""
    return [argv[-1] if "get" in argv else "show" for argv, _ in fake.calls]


ONE_CHECK = ["show", "10.10.10.1", "10.10.20.1"]


@pytest.mark.parametrize(
    ("route", "named"),
    [
        (HOST_ROUTE, "a route to 10.10.20.2/32 on eth0"),
        (
            {"dst": "10.10.20.0/25", "gateway": "198.51.100.1", "dev": "eth0", "flags": []},
            "a route to 10.10.20.0/25 on eth0",
        ),
        (SAME_AS_OURS, "a route to 10.10.20.0/24 on eth0"),
        ({"dst": "10.10.10.1", "dev": "eth0", "flags": []}, "a route to 10.10.10.1/32 on eth0"),
        ({"dst": "10.10.20.0/25", "type": "blackhole", "flags": []}, "10.10.20.0/25 (blackhole)"),
        (
            {
                "dst": "10.10.20.0/25",
                "flags": [],
                "nexthops": [{"dev": "tun0", "flags": []}, {"dev": "eth0", "flags": []}],
            },
            "a route to 10.10.20.0/25 on eth0, tun0",
        ),
    ],
    ids=[
        "one host",
        "a part of the LAN",
        "the same prefix",
        "the server",
        "blackhole",
        "multipath",
    ],
)
@pytest.mark.parametrize("first", [False, True], ids=["appended", "prepended"])
def test_a_route_around_the_tunnel_is_found_wherever_it_is_in_the_table(
    monkeypatch: pytest.MonkeyPatch, route: Route, named: str, first: bool
) -> None:
    fake = tunnel_is_up(monkeypatch)
    fake.table.insert(0 if first else len(fake.table), route)  # `ip route prepend` and `append`
    with pytest.raises(RouteError) as info:
        routes.check_routes("tun0", SERVER, TUNNEL, [LAN])
    assert named in str(info.value) and "around the VPN, unencrypted" in str(info.value)


@pytest.mark.parametrize(
    "route",
    [
        {"dst": "default", "gateway": "192.0.2.1", "dev": "eth1", "flags": []},
        {"dst": "10.0.0.0/8", "dev": "eth0", "flags": []},
        {"dst": "10.10.0.0/16", "gateway": "198.51.100.1", "dev": "eth0", "flags": []},
        {"dst": "203.0.113.0/24", "dev": "eth0", "scope": "link", "flags": []},
        {"dst": "10.10.20.0/25", "dev": "tun0", "flags": []},
        {
            "dst": "10.10.20.128/25",
            "flags": [],
            "nexthops": [{"dev": "tun0", "flags": []}, {"dev": "tun0", "flags": []}],
        },
    ],
    ids=[
        "new default",
        "wider 10/8",
        "wider 10.10/16",
        "unrelated",
        "part on tun0",
        "multipath tun0",
    ],
)
def test_a_change_that_leaves_our_networks_in_the_tunnel_is_no_problem(
    monkeypatch: pytest.MonkeyPatch, route: Route
) -> None:
    fake = tunnel_is_up(monkeypatch)
    fake.table.append(route)
    routes.check_routes("tun0", SERVER, TUNNEL, [LAN])  # does not raise
    assert check_commands(fake) == ONE_CHECK


def test_the_routes_of_the_lan_and_the_tunnel_that_are_ours_are_not_a_conflict(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    fake = tunnel_is_up(monkeypatch)
    assert fake.routes_of("tun0") == ["10.10.10.0/24", "10.10.20.0/24"]
    routes.check_routes("tun0", SERVER, TUNNEL, [LAN])
    with pytest.raises(RouteError, match="already has a route to 10.10.10.0/24 on tun0"):
        routes.refuse_conflicts([TUNNEL, LAN])  # without `ours`, the same table is a conflict


@pytest.mark.parametrize(
    ("change", "asked"),
    [
        (lambda fake: fake.policy.update({"10.10.20.1": "eth0"}), "10.10.20.1"),  # ip rule add
        (lambda fake: fake.disappears("10.10.20.0/24"), "10.10.20.1"),  # ip route del
        (lambda fake: fake.device_down("tun0"), "10.10.10.1"),  # ip link set tun0 down
    ],
    ids=["a policy rule", "our route deleted", "the device is down"],
)
def test_what_the_table_does_not_show_is_found_by_asking_the_kernel(
    monkeypatch: pytest.MonkeyPatch, change: Callable[[FakeIp], object], asked: str
) -> None:
    fake = tunnel_is_up(monkeypatch)
    change(fake)
    with pytest.raises(RouteError, match=f"packets for {asked} through eth0, not through tun0"):
        routes.check_routes("tun0", SERVER, TUNNEL, [LAN])


def test_neither_half_of_the_check_is_enough(monkeypatch: pytest.MonkeyPatch) -> None:
    # The route to one host is in the table but is not what the kernel is asked about, and the
    # policy rule is what the table does not show. Each needs its own half.
    fake = tunnel_is_up(monkeypatch, HOST_ROUTE)
    routes.verify_routes("tun0", SERVER, [LAN])  # the half that asks: nothing wrong there
    with pytest.raises(RouteError, match="10.10.20.2/32"):
        routes.refuse_conflicts([TUNNEL, LAN], ours="tun0")
    fake.table.remove(HOST_ROUTE)
    fake.policy = {"10.10.20.1": "eth0"}
    routes.refuse_conflicts([TUNNEL, LAN], ours="tun0")  # the half that reads: nothing wrong
    with pytest.raises(RouteError, match="through eth0"):
        routes.verify_routes("tun0", SERVER, [LAN])


def test_the_watch_reads_away_what_was_reported_before_it_checks(
    monkeypatch: pytest.MonkeyPatch, watches: Callable[[], routes.RouteWatch]
) -> None:
    fake = tunnel_is_up(monkeypatch)
    watch = watches()
    fake.reported(3)  # the client's own device and routes, as the kernel reports them
    watch.start("tun0", SERVER, TUNNEL, [LAN])
    assert check_commands(fake) == ONE_CHECK  # the check at the start
    assert fake.netlink is not None and not fake.netlink.readable()


def test_a_quiet_kernel_costs_no_check(
    monkeypatch: pytest.MonkeyPatch, watches: Callable[[], routes.RouteWatch]
) -> None:
    fake = tunnel_is_up(monkeypatch)
    watch = started(fake, watches)
    watch.poll()
    watch.poll()
    assert fake.calls == []


def test_one_message_is_one_check_and_the_watch_is_quiet_again_after_it(
    monkeypatch: pytest.MonkeyPatch, watches: Callable[[], routes.RouteWatch]
) -> None:
    fake = tunnel_is_up(monkeypatch)
    watch = started(fake, watches)
    fake.reported()
    watch.poll()
    assert check_commands(fake) == ONE_CHECK
    assert fake.netlink is not None and not fake.netlink.readable()  # else the loop would spin
    watch.poll()
    assert check_commands(fake) == ONE_CHECK


def test_a_burst_of_messages_is_one_check(
    monkeypatch: pytest.MonkeyPatch, watches: Callable[[], routes.RouteWatch]
) -> None:
    fake = tunnel_is_up(monkeypatch)
    watch = started(fake, watches)
    fake.reported(200)
    watch.poll()
    assert check_commands(fake) == ONE_CHECK
    assert fake.netlink is not None and not fake.netlink.readable()


def test_messages_that_the_kernel_had_to_drop_are_a_change(
    monkeypatch: pytest.MonkeyPatch, watches: Callable[[], routes.RouteWatch]
) -> None:
    fake = tunnel_is_up(monkeypatch)
    watch = started(fake, watches)
    assert fake.netlink is not None
    fake.netlink.lose()  # nothing else is waiting: only the news that some messages are gone
    watch.poll()
    assert check_commands(fake) == ONE_CHECK
    assert not fake.netlink.readable()


def test_another_error_of_the_socket_is_not_swallowed(
    monkeypatch: pytest.MonkeyPatch, watches: Callable[[], routes.RouteWatch]
) -> None:
    fake = tunnel_is_up(monkeypatch)
    watch = started(fake, watches)
    assert fake.netlink is not None

    def broken(size: int) -> bytes:
        raise OSError(errno.EBADF, os.strerror(errno.EBADF))

    monkeypatch.setattr(fake.netlink, "recv", broken)
    with pytest.raises(OSError, match="Bad file descriptor"):
        watch.poll()


def test_before_the_start_the_messages_are_read_away_and_nothing_is_checked(
    monkeypatch: pytest.MonkeyPatch, watches: Callable[[], routes.RouteWatch]
) -> None:
    fake = tunnel_is_up(monkeypatch)
    watch = watches()
    fake.reported(5)
    watch.poll()
    assert fake.calls == []  # there is no device yet, so there is nothing to protect
    assert fake.netlink is not None and not fake.netlink.readable()


def test_a_check_that_finds_nothing_says_one_line_and_not_at_info_level(
    monkeypatch: pytest.MonkeyPatch,
    watches: Callable[[], routes.RouteWatch],
    caplog: pytest.LogCaptureFixture,
) -> None:
    caplog.set_level("DEBUG", logger="busvpn")
    fake = tunnel_is_up(monkeypatch)
    watch = started(fake, watches)
    caplog.clear()
    fake.reported(10)
    watch.poll()
    assert [(r.levelname, r.getMessage()) for r in caplog.records] == [
        ("DEBUG", "routes checked: no route leads around tun0")
    ]


def test_the_start_says_one_line_at_info_level_naming_what_is_watched(
    monkeypatch: pytest.MonkeyPatch,
    watches: Callable[[], routes.RouteWatch],
    caplog: pytest.LogCaptureFixture,
) -> None:
    caplog.set_level("INFO", logger="busvpn")
    fake = tunnel_is_up(monkeypatch)
    caplog.clear()  # the line of our route that was added
    started(fake, watches)
    assert [r.getMessage() for r in caplog.records] == [
        f"watching the routes of {OUR_NETWORKS}: one that leads around tun0 ends the client"
    ]


def test_a_route_that_appears_while_the_vpn_runs_ends_it_with_the_route_and_the_consequence(
    monkeypatch: pytest.MonkeyPatch, watches: Callable[[], routes.RouteWatch]
) -> None:
    fake = tunnel_is_up(monkeypatch)
    watch = started(fake, watches)
    fake.appears(HOST_ROUTE)  # what a DHCP server of a foreign network can hand out
    with pytest.raises(RouteError) as info:
        watch.poll()
    assert str(info.value) == (
        "cannot route 10.10.20.0/24 into the tunnel: this machine already has a route to "
        "10.10.20.2/32 on eth0, which could send traffic for 10.10.20.0/24 around the VPN, "
        f"unencrypted. {STOPPED}"
    )


def test_an_ip_that_fails_at_a_check_ends_the_vpn_too(
    monkeypatch: pytest.MonkeyPatch, watches: Callable[[], routes.RouteWatch]
) -> None:
    fake = tunnel_is_up(monkeypatch)
    watch = started(fake, watches)
    fake.broken = {"route show": subprocess.TimeoutExpired([IP], routes.TIMEOUT)}
    fake.reported()
    with pytest.raises(RouteError) as info:
        watch.poll()
    assert "route show' did not finish within 5 s" in str(info.value)
    assert str(info.value).endswith(STOPPED)


def test_a_route_that_is_there_when_the_watch_starts_is_not_blamed_on_the_vpn_stopping(
    monkeypatch: pytest.MonkeyPatch, watches: Callable[[], routes.RouteWatch]
) -> None:
    fake = tunnel_is_up(monkeypatch, HOST_ROUTE)
    with pytest.raises(RouteError) as info:
        watches().start("tun0", SERVER, TUNNEL, [LAN])
    assert "10.10.20.2/32 on eth0" in str(info.value) and "stopped" not in str(info.value)
    assert fake.calls != []


def test_the_real_socket_listens_to_links_routes_and_rules_and_needs_no_root() -> None:
    sock = routes._open_netlink()
    with sock:
        assert sock.getsockname()[1] == 0x1 | 0x40 | 0x80  # RTMGRP_LINK, _IPV4_ROUTE, _IPV4_RULE
        assert sock.getblocking() is False
        with pytest.raises(BlockingIOError):  # nothing to read, and no wait
            sock.recv(65536)


class RefusingSocket:
    """routes.socket, with a socket() that fails, or one whose bind() fails."""

    AF_NETLINK, SOCK_RAW, SOCK_NONBLOCK, NETLINK_ROUTE = 16, 3, 2048, 0

    def __init__(self, fail_at: str) -> None:
        self.fail_at = fail_at
        self.made: list[RefusingSocket.Made] = []

    class Made:
        closed = False

        def bind(self, address: object) -> None:
            raise OSError(errno.EPERM, "Operation not permitted")

        def close(self) -> None:
            self.closed = True

    def socket(self, *args: object) -> RefusingSocket.Made:
        if self.fail_at == "socket":
            raise OSError(errno.EAFNOSUPPORT, "Address family not supported by protocol")
        self.made.append(RefusingSocket.Made())
        return self.made[-1]


@pytest.mark.parametrize(
    ("fail_at", "reason"),
    [("socket", "Address family not supported"), ("bind", "Operation not permitted")],
)
def test_a_watch_that_cannot_be_opened_is_a_route_error_and_leaves_no_socket(
    monkeypatch: pytest.MonkeyPatch, fail_at: str, reason: str
) -> None:
    refusing = RefusingSocket(fail_at)
    monkeypatch.setattr(routes, "socket", refusing)
    with pytest.raises(RouteError) as info:
        routes._open_netlink()
    assert str(info.value).startswith("cannot ask the kernel to report changes of the routes: ")
    assert reason in str(info.value)
    assert all(made.closed for made in refusing.made)
