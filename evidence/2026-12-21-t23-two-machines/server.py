#!/usr/bin/env python3
"""T23, server side: the VPN server, the LAN host and what the other end sees (R10, R11, D24).

Run on the server VM, as root, before the client script runs on the client VM:

    sudo -n .venv/bin/python -B evidence/2026-12-21-t23-two-machines/server.py run --label NAME
    sudo -n .venv/bin/python -B evidence/2026-12-21-t23-two-machines/server.py check  # reads only

`run` starts busvpn-server.service (and busvpn-lan.service with it), two temporary iperf3 servers
(10.10.20.2 inside the namespace busvpn-lan, for the tunnel; the server's own address, for the
baseline) and the captures, and waits. It ends when the tar of the client script has arrived by
scp (in the home directory of the user who ran sudo, or --tar-dir), after Ctrl+C (SIGINT, SIGTERM,
SIGHUP), when the file `runs/LABEL/server/STOP` exists, or by itself 30 minutes after the start,
whichever comes first. Then it stops everything it started, collects the journal of the window,
judges what the server side saw and, if the tar has arrived, runs `crosscheck.py` on the two.

It changes nothing that is not undone by stopping the two units and killing its own children: no
NetworkManager, no `enp0s3`, no route, sysctl or nftables rule of its own. Whatever the units do
while they run (tun0, lan0, the table `busvpn`, ip_forward) is shown to be gone again by comparing
the system before and after. Captures stay small on purpose: tcpdump on the real interface at the
speed of the throughput runs would fill the disk and load the VM that is being measured, so the
captures are limited by packet count (they cover phase A of the client: handshake, marker ping) or
by a filter that leaves out the two iperf3 data streams.

Exit code 0: every check passed. 1: a check failed. 2: the run broke or was refused.
"""

from __future__ import annotations

import argparse
import json
import os
import pwd
import re
import shlex
import shutil
import signal
import subprocess
import sys
import tarfile
import threading
import time
from dataclasses import dataclass, field
from datetime import datetime
from pathlib import Path
from types import FrameType
from typing import Any, Protocol

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
sys.dont_write_bytecode = True

import common  # noqa: E402
from common import ACCEPTED, WEB, Proc, Report, server_sessions  # noqa: E402

PORT = 8443
IPERF_PORT = 5201
MARKER = "BUSVPN-MARKER-01"
SIGNALS = (signal.SIGINT, signal.SIGTERM, signal.SIGHUP)
QUIET = 0.05
TICKS = os.sysconf("SC_CLK_TCK")
BREAKS = {
    "leave-iperf3": "the iperf3 server of the LAN host is not stopped at the end (SF3)",
    "change-node": "something is added to the node at the end, as a unit that leaves a trace (SF2)",
}


class Refused(Exception):
    """A precondition is not met. Nothing was started."""


# ---- the thing that is started and stopped -----------------------------------------------------


class Target(Protocol):
    """The server and the LAN host: the two systemd units on the real VM, the lab's own programs
    in the rehearsal. Everything else in this file is the same for both."""

    node: list[str]  # the prefix of a command in the node where the server runs (empty: here)
    lan: list[str]  # and in the node of the LAN host
    wan_if: str
    lan_if: str

    def units(self) -> dict[str, str]: ...
    def start(self) -> None: ...
    def stop(self) -> None: ...
    def main_pid(self) -> int: ...
    def alive(self) -> bool: ...
    def log(self, since: float, iso: bool = False) -> str: ...


def run_text(command: list[str], timeout: float = 30.0) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        command, capture_output=True, text=True, timeout=timeout, stdin=subprocess.DEVNULL
    )


class SystemdTarget:
    """The real server VM (T21)."""

    server_unit = "busvpn-server.service"
    lan_unit = "busvpn-lan.service"

    def __init__(self, o: argparse.Namespace) -> None:
        self.node: list[str] = []
        self.lan = ["ip", "netns", "exec", o.lan_ns]
        self.wan_if = o.wan_if
        self.lan_if = o.lan_if
        self.o = o

    def units(self) -> dict[str, str]:
        return {
            unit: run_text(["systemctl", "is-active", unit]).stdout.strip() or "unknown"
            for unit in (self.server_unit, self.lan_unit)
        }

    def start(self) -> None:
        done = run_text(["systemctl", "start", self.server_unit], timeout=60)  # the LAN unit first
        if done.returncode != 0:
            status = run_text(["systemctl", "status", "--no-pager", self.server_unit]).stdout
            raise RuntimeError(
                f"systemctl start failed ({done.returncode}): {done.stderr}\n{status}"
            )

    def stop(self) -> None:
        done = run_text(["systemctl", "stop", self.server_unit, self.lan_unit], timeout=60)
        if done.returncode != 0:
            raise RuntimeError(f"systemctl stop failed ({done.returncode}): {done.stderr}")

    def main_pid(self) -> int:
        shown = run_text(["systemctl", "show", "-p", "MainPID", "--value", self.server_unit])
        return int(shown.stdout.strip() or 0)

    def alive(self) -> bool:
        return run_text(["systemctl", "is-active", "--quiet", self.server_unit]).returncode == 0

    def log(self, since: float, iso: bool = False) -> str:
        stamp = time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(since))
        command = ["journalctl", "-u", self.server_unit, "-u", self.lan_unit, "--no-pager"]
        command += ["--since", stamp, "-o", "short-iso-precise" if iso else "cat"]
        return run_text(command, timeout=60).stdout


# ---- what is measured around it ----------------------------------------------------------------


@dataclass
class Capture:
    """tcpdump in a node. Its standard output is a file of ours: tcpdump drops its rights after it
    has opened the interface and could not then open a file in the evidence directory."""

    name: str
    proc: Proc
    path: Path
    interface: str
    bpf: str
    limit: int  # packets after which tcpdump ends by itself; 0: it runs until it is stopped
    counts: dict[str, int] = field(default_factory=dict)

    def stop(self) -> dict[str, int]:
        if not self.counts:
            self.proc.stop(signal.SIGINT, 15)  # one with -c has ended by itself, which is fine
            for what in ("captured", "received by filter", "dropped by kernel"):
                found = re.search(rf"(\d+) packets {what}", self.proc.log)
                if not found:
                    raise RuntimeError(self.proc.failure(f"tcpdump {self.name}: no statistics"))
                self.counts[what] = int(found[1])
        return self.counts


def start_capture(
    out: Path, node: list[str], name: str, interface: str, bpf: str, limit: int, snaplen: int
) -> Capture:
    path = out / f"{name}.pcap"
    command = [
        *node,
        "tcpdump",
        "-i",
        interface,
        "-n",
        "-s",
        str(snaplen),
        "-U",
        "--immediate-mode",
    ]
    # 32 MiB of buffer: the frames of a bulk transfer are large (segmentation is not yet done where
    # tcpdump looks), and the default buffer holds only a few of them.
    command += ["-B", "32768", "-w", "-"] + (["-c", str(limit)] if limit else []) + [bpf]
    proc = Proc(f"tcpdump {name}", command, out / f"{name}.tcpdump.txt", stdout=path)
    proc.wait_for(r"listening on ", 10)
    return Capture(name, proc, path, interface, bpf, limit)


def firewall_counters(node: list[str]) -> tuple[dict[str, int], str] | None:
    """The packets that each rule of the table `busvpn` has counted, by the rule's comment, and the
    raw answer of nft. None if there is no such table (nft says so, and the reason is kept)."""
    done = run_text([*node, "/usr/sbin/nft", "-j", "list", "table", "ip", "busvpn"])
    if done.returncode != 0:
        return None
    counts: dict[str, int] = {}
    for item in json.loads(done.stdout)["nftables"]:
        rule = item.get("rule")
        if not rule or "comment" not in rule:
            continue
        for expression in rule["expr"]:
            if "counter" in expression:
                counts[rule["comment"]] = int(expression["counter"]["packets"])
    return counts, done.stdout


def proc_ticks(pid: int) -> int:
    fields = Path(f"/proc/{pid}/stat").read_text().rsplit(")", 1)[1].split()
    return int(fields[11]) + int(fields[12])


def vm_cpu() -> tuple[int, int]:
    user, nice, system, idle, iowait, irq, softirq, steal = map(
        int, Path("/proc/stat").read_text().splitlines()[0].split()[1:9]
    )
    busy = user + nice + system + irq + softirq + steal
    return busy, busy + idle + iowait


def wait_quiet(limit: float) -> float:
    """Wait until this VM has been at most 5 % busy for half a second; return the last reading."""
    deadline = time.monotonic() + limit
    while True:
        first = vm_cpu()
        time.sleep(0.5)  # the length of the window, not a wait for something
        last = vm_cpu()
        busy = (last[0] - first[0]) / max(1, last[1] - first[1])
        if busy <= QUIET or time.monotonic() >= deadline:
            return busy


class Sampler(threading.Thread):
    """Once a second: the time, the CPU ticks of the server program and of the whole VM. The
    readings before and after are the ones that count; the rest lets crosscheck.py give the CPU of
    a single run (approximately: one reading a second)."""

    def __init__(self, pid: int) -> None:
        super().__init__(daemon=True)
        self.pid = pid
        self.samples: list[tuple[float, int, int, int]] = []
        self.done = threading.Event()

    def run(self) -> None:
        while not self.done.is_set():
            try:
                ticks = proc_ticks(self.pid)
            except (OSError, IndexError):
                break  # the program has gone: the last reading stays
            busy, total = vm_cpu()
            self.samples.append((time.time(), ticks, busy, total))
            self.done.wait(1.0)

    def finish(self) -> None:
        self.done.set()
        self.join(timeout=5)


def system_state(node: list[str]) -> dict[str, str]:
    """What this run must leave as it found it: links, addresses, routes, rules, forwarding, the
    firewall, the network namespaces and the listening sockets of the node where the server runs
    (and, on the real VM, the connection list of NetworkManager and the state of the units)."""

    def out(*command: str) -> str:
        done = run_text([*node, *command])
        return done.stdout if done.returncode == 0 else f"({command[0]} exit {done.returncode})"

    nmcli = (
        out("nmcli", "-t", "-f", "NAME,TYPE,DEVICE", "connection", "show")
        if not node and shutil.which("nmcli")
        else "(not looked at)"
    )
    return {
        "ip -br link": out("ip", "-br", "link"),
        "ip -4 -br addr": out("ip", "-4", "-br", "addr"),
        "ip route": out("ip", "route"),
        "ip -4 rule": out("ip", "-4", "rule"),
        "ip_forward": out("cat", "/proc/sys/net/ipv4/ip_forward"),
        "nft list ruleset": out("/usr/sbin/nft", "list", "ruleset"),
        "ip netns list": run_text(["ip", "netns", "list"]).stdout,
        "listening sockets": "\n".join(sorted(out("ss", "-tlnH").splitlines())),
        "nmcli connections": "\n".join(sorted(nmcli.splitlines())),
    }


# ---- the run -----------------------------------------------------------------------------------


@dataclass
class Run:
    o: argparse.Namespace
    target: Target
    report: Report
    out: Path
    stop: threading.Event
    captures: list[Capture] = field(default_factory=list)
    children: list[Proc] = field(default_factory=list)
    started: float = 0.0  # time.time() of the start of the run
    pid: int = 0  # of the server program
    firewall: tuple[dict[str, int], str] | None = None
    tar: Path | None = None  # the client's results, once they have arrived
    tar_seen: dict[Path, tuple[int, float]] = field(default_factory=dict)
    tcpdump_before: set[int] = field(default_factory=set)
    notes: list[str] = field(default_factory=list)

    def shown(self, name: str, command: list[str], text: str) -> None:
        (self.out / f"{name}.txt").write_text(f"$ {shlex.join(command)}\n{text}")


def preflight(o: argparse.Namespace, target: Target, real: bool) -> list[str]:
    """What stops a run, one line each; empty if it can start. Reads only."""
    problems = []
    if os.geteuid() != 0:
        problems.append("not root: run it with sudo -n")
    for tool in ("tcpdump", "tshark", "iperf3", "ip", "ss"):
        if not shutil.which(tool):
            problems.append(f"{tool} is not installed")
    if real:
        for unit, state in target.units().items():
            if state not in ("inactive", "unknown"):
                problems.append(f"{unit} is {state}: stop it first, a session may be in use")
        if o.lan_ns in run_text(["ip", "netns", "list"]).stdout:
            problems.append(
                f"the namespace {o.lan_ns} exists already (is busvpn-lan.service running?)"
            )
    if common.running(("iperf3",)):
        problems.append("an iperf3 is running already (it would take port 5201)")
    free = shutil.disk_usage(o.out.parent if o.out.parent.exists() else Path("/")).free
    if free < 500_000_000:
        problems.append(f"only {free // 1_000_000} MB free where the results go, need 500")
    if real:
        shown = run_text(["ip", "-4", "-br", "addr", "show", "dev", o.wan_if]).stdout
        if o.server_ip not in shown:
            problems.append(
                f"{o.wan_if} does not have {o.server_ip}: {shown.strip() or 'no output'}"
            )
    return problems


def listening_on(run: Run) -> None:
    """The units are up: the server says so, and the program is the one that systemd names."""
    o, target = run.o, run.target
    deadline = time.monotonic() + 30
    want = f"listening on {o.server_ip}:{PORT}"
    while want not in target.log(run.started - 1):
        if time.monotonic() > deadline:
            raise RuntimeError(f"the server did not say {want!r} within 30 s")
        time.sleep(0.2)  # until the journal has the line


def start_iperf(run: Run, node: list[str], name: str, address: str) -> Proc:
    command = [*node, "iperf3", "-s", "-B", address, "--forceflush"]
    proc = Proc(f"iperf3 server {name}", command, run.out / f"iperf3-{name}.log")
    run.children.append(proc)
    proc.wait_for(r"Server listening", 10)
    return proc


def arrived_tar(run: Run) -> Path | None:
    """The tar of the client script, once scp has finished writing it: it is new (made after this
    run started), a valid tar, and its size has not changed for two seconds."""
    now = time.monotonic()
    for path in Path(run.o.tar_dir).glob("t23-client-*.tar"):
        try:
            stat = path.stat()
        except OSError:
            continue  # gone again
        if stat.st_mtime < run.started - 1:
            continue
        size, since = run.tar_seen.get(path, (-1, now))
        if size != stat.st_size:
            size, since = stat.st_size, now
        run.tar_seen[path] = (size, since)
        if now - since >= 2 and tarfile.is_tarfile(path):
            return path
    return None


def wait_for_stop(run: Run, deadline: float) -> str:
    """Until the client's tar has arrived, the stop file exists, a signal came, the time is up, or
    the server went away."""
    stop_file = run.out / "STOP"
    last = time.monotonic()
    while True:
        if run.stop.is_set():
            return "a signal"
        if stop_file.exists():
            return f"the file {stop_file.name}"
        run.tar = arrived_tar(run)
        if run.tar:
            return f"the arrival of the client's results, {run.tar.name}"
        now = time.monotonic()
        if now >= deadline:
            return "the time limit of the run"
        if not run.target.alive():
            return "the server ending by itself (see the journal)"
        if now - last >= 30:
            last = now
            sessions = server_sessions(run.target.log(run.started - 1))
            left = (deadline - now) / 60
            run.report.progress(
                f"waiting: {len(sessions)} session(s) so far; it ends when the tar of the client "
                f"arrives in {run.o.tar_dir}, by itself in {left:.0f} min, or at once with "
                f"Ctrl+C"
            )
        run.stop.wait(0.5)


def serve(o: argparse.Namespace, target: Target, stop: threading.Event, real: bool = True) -> int:
    """The whole run on the server side. Returns the exit code."""
    out = Path(o.out)
    started = time.monotonic()
    problems = preflight(o, target, real)
    if problems:
        print("REFUSED: " + "; ".join(problems), file=sys.stderr)  # nothing is created
        return 2
    out.mkdir(parents=True, exist_ok=True)
    give_back(o, out)
    report = Report(out / "verdicts.txt")
    run = Run(o, target, report, out, stop)
    broke = False
    sampler: Sampler | None = None
    before = system_state(target.node)
    after = before
    run.tcpdump_before = common.running(("tcpdump",))
    try:
        header(run)
        busy = wait_quiet(10)
        report.verdict(
            "SV0",
            busy <= QUIET,
            f"this VM was quiet when the run started ({busy:.1%} busy over half a second, "
            "limit 5 %)"
            "; the client VM is judged by its own script",
        )
        run.started = time.time()
        report.progress("starting the server and the LAN host")
        target.start()
        listening_on(run)
        pid = run.pid = target.main_pid()
        report.progress(
            f"the server runs (pid {pid}); starting the iperf3 servers and the captures"
        )
        start_iperf(run, target.lan, "lan", o.lan_host)
        start_iperf(run, target.node, "baseline", o.server_ip)
        run.captures += [
            start_capture(
                out,
                target.node,
                "wan-8443",
                target.wan_if,
                f"host {o.client_ip} and tcp port {PORT}",
                o.capture_packets,
                4096,
            ),
            start_capture(
                out,
                target.node,
                "wan-else",
                target.wan_if,
                f"host {o.client_ip} and host {o.server_ip} and not tcp port {PORT} "
                f"and not tcp port {IPERF_PORT}",
                0,  # no limit: it has to see the end, headers are enough
                192,
            ),
            start_capture(out, target.node, "lan", target.lan_if, "ip", o.capture_packets, 4096),
        ]
        sampler = Sampler(pid)
        sampler.start()
        deadline = time.monotonic() + 60 * o.timeout_min
        latest = datetime.fromtimestamp(time.time() + 60 * o.timeout_min)
        report.progress(
            f"READY: the client script can run now. This script ends when the tar of the client "
            f"arrives in {o.tar_dir} (scp), or with Ctrl+C, or at {latest:%H:%M:%S} at the latest"
        )
        reason = wait_for_stop(run, deadline)
        report.progress(f"ending, because of {reason}")
        run.notes.append(f"ended because of {reason}")
    except (Exception, KeyboardInterrupt) as exc:
        broke = True
        report.say(f"ERROR  the run broke, what follows is not proven: {type(exc).__name__}: {exc}")
    finally:
        # Everything that was started goes, whatever happened above. A second signal waits.
        ended = time.time()
        if sampler:
            sampler.finish()
        for capture in run.captures:
            try:
                capture.stop()
            except (RuntimeError, OSError) as exc:
                report.say(f"ERROR  {exc}")
                broke = True
        for child in run.children:
            if o.break_ == "leave-iperf3" and "lan" in child.name:
                continue  # the breakage: it stays
            child.kill()
        try:
            # Read at the end of the sessions and before the units go: the rules go with them.
            run.firewall = firewall_counters(target.node)
        except (OSError, ValueError, KeyError) as exc:
            report.say(f"ERROR  the counters of the firewall could not be read: {exc}")
        try:
            target.stop()
        except (RuntimeError, OSError) as exc:
            report.say(f"ERROR  the units could not be stopped: {exc}")
            broke = True
        if o.break_ == "change-node":
            run_text([*target.node, "ip", "link", "add", "t23dummy0", "type", "dummy"])
    try:
        after = system_state(target.node)
        deadline = time.monotonic() + 10
        while after != before and time.monotonic() < deadline:
            time.sleep(0.3)  # until the kernel has finished removing what the units made
            after = system_state(target.node)
        judge(run, sampler, before, after, ended)
    except (Exception, KeyboardInterrupt) as exc:
        broke = True
        report.say(f"ERROR  the checks broke: {type(exc).__name__}: {exc}")
    finally:
        for child in run.children:
            child.kill()
        if o.break_ == "change-node":
            run_text([*target.node, "ip", "link", "del", "t23dummy0"])
        give_back(o, out)
    code = report.result(started, broke)
    if run.tar and not broke:
        code = max(code, cross(run))
    elif run.tar:
        print("\nThe crosscheck is not done: the run broke.")
    else:
        print(
            f"\nNo tar of the client arrived: crosscheck.py was not run. When it is here:\n"
            f"    {sys.executable} -B {HERE / 'crosscheck.py'} --client-tar TAR "
            f"--server-dir {out}"
        )
    give_back(o, out)
    return code


def give_back(o: argparse.Namespace, out: Path) -> None:
    """What this run made as root belongs to the user who ran sudo: the results of the run and the
    directories above it that it had to create."""
    if not o.chown:
        return
    top = out.parent
    above = (
        [top.parent] if top.parent.is_relative_to(HERE) and top.parent.stat().st_uid == 0 else []
    )
    for path in [*above, top, *top.rglob("*")]:
        os.chown(path, *o.chown, follow_symlinks=False)


def cross(run: Run) -> int:
    """crosscheck.py on the client's tar and these results. Its output is the end of the run."""
    assert run.tar is not None
    dest = run.out.parent / "client"
    dest.mkdir(exist_ok=True)
    shutil.copy2(run.tar, dest / run.tar.name)
    command = [sys.executable, "-B", str(HERE / "crosscheck.py")]
    command += ["--client-tar", str(dest / run.tar.name), "--server-dir", str(run.out)]
    print(flush=True)
    return subprocess.run(command, stdin=subprocess.DEVNULL).returncode


def header(run: Run) -> None:
    report, o = run.report, run.o

    def first(*command: str) -> str:
        done = run_text(list(command))
        return (done.stdout or done.stderr).splitlines()[0].strip().rstrip(".")

    cpuinfo = Path("/proc/cpuinfo").read_text().splitlines()
    model = next((x.split(":", 1)[1].strip() for x in cpuinfo if x.startswith("model name")), "?")
    meminfo = Path("/proc/meminfo").read_text().splitlines()[0].split(":")[1].strip()
    report.say(
        "T23 server side. Two VirtualBox VMs on one laptop, host-only network 192.168.56.0/24"
    )
    report.say(f"date    {datetime.now().astimezone().isoformat(timespec='seconds')}")
    report.say(f"commit  {commit_line()}")
    report.say(f"command {shlex.join(sys.argv)}")
    report.say(
        f"tools   {first('tshark', '--version')}; {first('tcpdump', '--version')}; "
        f"{first('iperf3', '--version')}; kernel {os.uname().release}"
    )
    report.say(f"host    {os.cpu_count()} CPUs ({model}), {meminfo} memory")
    report.say(
        f"setup   server {o.server_ip} on {o.wan_if}, LAN host {o.lan_host} (interface "
        f"{o.lan_if}), "
        f"expected client {o.client_ip} as {o.client_name!r}; {run.target.__class__.__name__}"
    )
    if o.break_:
        report.say(f"DAMAGED ON PURPOSE (--break {o.break_}): {BREAKS[o.break_]}")
    report.say()


def commit_line() -> str:
    root = HERE.parents[1]
    commit = run_text(["git", "-C", str(root), "rev-parse", "--short", "HEAD"]).stdout.strip()
    status = run_text(
        [
            "git",
            "-C",
            str(root),
            "status",
            "--porcelain",
            "--",
            "src",
            "deploy",
            "scripts",
            "config",
        ]
    ).stdout.splitlines()
    tree = "UNCOMMITTED changes in " + ", ".join(x[3:] for x in status) if status else "tree clean"
    return f"{commit}, {tree} (the evidence scripts themselves are not part of that check)"


# ---- the checks --------------------------------------------------------------------------------


def tshark(run: Run, pcap: Path, name: str, display_filter: str, *fields: str) -> list[list[str]]:
    """One row per frame that matches, kept in a file with its command."""
    command = ["tshark", "-r", str(pcap), "-n", "-d", f"tcp.port=={PORT},tls", "-Y", display_filter]
    command += ["-T", "fields", "-E", "separator=/t", "-E", "occurrence=a"]
    for field_name in fields:
        command += ["-e", field_name]
    done = run_text(command, timeout=120)
    if done.returncode != 0:
        raise RuntimeError(f"tshark failed for {name}: {done.stderr}")
    run.shown(name, ["tshark", "-r", pcap.name, *command[3:]], done.stdout or "(no output)\n")
    return [line.split("\t") for line in done.stdout.splitlines()]


def judge(
    run: Run,
    sampler: Sampler | None,
    before: dict[str, str],
    after: dict[str, str],
    ended: float,
) -> None:
    o, report, out = run.o, run.report, run.out
    log = run.target.log(run.started - 1)
    (out / "journal.txt").write_text(log)
    (out / "journal-iso.txt").write_text(run.target.log(run.started - 1, iso=True))
    sessions = server_sessions(log)
    strangers = re.findall(r"connection from (\S+) closed", log)
    wrong = [s for s in sessions if s.name != o.client_name or s.address != o.client_ip]
    unended = [s for s in sessions if not s.ended]
    listening = f"listening on {o.server_ip}:{PORT}" in log

    report.verdict(
        "SV1",
        listening,
        f"the server said 'listening on {o.server_ip}:{PORT}' (only the host-only address, "
        f"not 0.0.0.0) after the units were started; {run.target.__class__.__name__}",
    )
    first = sessions[0].started if sessions else 0.0
    last = max((s.ended for s in sessions), default=0.0)
    lengths = [s.ended - s.started for s in sessions if s.ended]
    suites = sorted({s.cipher for s in sessions})
    report.verdict(
        "SV2",
        bool(sessions) and not wrong and not unended,
        f"{len(sessions)} session(s) of {o.client_name!r} from {o.client_ip} started and ended "
        f"({len(sessions) - len(unended)} ended); cipher {', '.join(suites) or '-'}; "
        f"session length median {common.median(lengths):.1f} s "
        f"(smallest {min(lengths, default=0):.2f}, "
        f"largest {max(lengths, default=0):.1f}); from other names or addresses: "
        f"{[(s.name, s.address) for s in wrong] or 'none'}; never ended: {len(unended)}; "
        f"connections of strangers in the window: {len(strangers)}"
        + (f" ({sorted(set(strangers))})" if strangers else "")
        + ("" if sessions else " (no session at all: did the client script run?)"),
    )

    # The LAN host saw the client's tunnel address, not the server's: no NAT.
    accepted = ACCEPTED.findall((out / "iperf3-lan.log").read_text())
    base_accepted = ACCEPTED.findall((out / "iperf3-baseline.log").read_text())
    web = [m.groups() for line in log.splitlines() if (m := WEB.match(line))]
    lan_rows = tshark(
        run,
        out / "lan.pcap",
        "lan-marker",
        f'frame contains "{MARKER}"',
        "ip.src",
        "ip.dst",
        "icmp.type",
    )
    requests = [r for r in lan_rows if r[2] == "8"]
    replies = [r for r in lan_rows if r[2] == "0"]
    from_client = tshark(
        run, out / "lan.pcap", "lan-wan-address", f"ip.addr=={o.client_ip}", "frame.number"
    )
    web_ok = [w for w in web if w[0] == o.tunnel_client]
    report.verdict(
        "SV3",
        bool(accepted)
        and all(ip == o.tunnel_client for ip, _ in accepted)
        and len(requests) >= o.marker_pings
        and len(replies) >= o.marker_pings
        and all(r[0] == o.tunnel_client and r[1] == o.lan_host for r in requests)
        and not from_client,
        f"the LAN host saw the source {o.tunnel_client} and no NAT: {len(accepted)} iperf3 "
        f"connections accepted at {o.lan_host}, all from {sorted({ip for ip, _ in accepted})}; "
        f"{len(requests)} marker echo requests ({o.marker_pings} expected) and {len(replies)} "
        f"replies on {run.target.lan_if} from {sorted({r[0] for r in requests})}; "
        f"{len(from_client)} frames with the client's WAN "
        f"address {o.client_ip} on {run.target.lan_if}; {len(web_ok)} page requests in the log of "
        f"the web server from {o.tunnel_client} (of {len(web)})",
    )
    wire_marker = tshark(
        run, out / "wan-8443.pcap", "wan-marker", f'frame contains "{MARKER}"', "frame.number"
    )
    report.verdict(
        "SV4",
        not wire_marker and len(requests) + len(replies) > 0,
        f"the marker is in plaintext on {run.target.lan_if} ({len(requests)} requests and "
        f"{len(replies)} replies: the positive control) and not on {o.wan_if} "
        f"({len(wire_marker)} frames in the capture of the connection to port {PORT})",
    )
    hello = tshark(
        run,
        out / "wan-8443.pcap",
        "wan-handshake",
        "tls.handshake",
        "tcp.stream",
        "ip.src",
        "tls.handshake.type",
    )
    streams: dict[str, list[tuple[str, int]]] = {}
    for stream, src, kinds in hello:
        for kind in kinds.split(","):
            who = "client" if src == o.client_ip else "server" if src == o.server_ip else src
            streams.setdefault(stream, []).append((who, int(kind)))
    ours = [("client", 1), ("server", 2)]
    report.verdict(
        "SV5",
        bool(streams) and all(messages == ours for messages in streams.values()),
        f"seen from the server, without any key: in each of the {len(streams)} connection(s) to "
        f"port {PORT} that the capture holds, the readable handshake messages are exactly "
        f"{ours} (ClientHello and ServerHello); the same as the client sees (V1.1)"
        + ("" if all(m == ours for m in streams.values()) else f"; SEEN: {streams}"),
    )

    # Everything else that passed between the two machines, outside the tunnel and the iperf3 data.
    names = ("time", "src", "dst", "proto", "icmp", "tcp_src", "tcp_dst", "udp_dst")
    rows = [
        dict(zip(names, row, strict=False))
        for row in tshark(
            run,
            out / "wan-else.pcap",
            "wan-else",
            "ip",
            "frame.time_epoch",
            "ip.src",
            "ip.dst",
            "ip.proto",
            "icmp.type",
            "tcp.srcport",
            "tcp.dstport",
            "udp.dstport",
        )
    ]
    echo_request = [r for r in rows if r["proto"] == "1" and r["icmp"] == "8"]
    echo_reply = [r for r in rows if r["proto"] == "1" and r["icmp"] == "0"]
    ssh = [r for r in rows if "22" in (r["tcp_src"], r["tcp_dst"]) and float(r["time"]) >= last > 0]
    other = [r for r in rows if r not in echo_request + echo_reply + ssh]
    echo_ok = all(r["src"] == o.client_ip for r in echo_request) and all(
        r["src"] == o.server_ip for r in echo_reply
    )
    report.verdict(
        "SV6",
        not other and echo_ok and len(echo_request) == len(echo_reply),
        f"between {o.client_ip} and {o.server_ip}, apart from TLS to port {PORT} and the iperf3 "
        f"data of the baseline (port {IPERF_PORT}; not captured, see the header): "
        f"{len(echo_request)} ping requests and {len(echo_reply)} replies (the baseline pings), "
        f"{len(ssh)} frames of SSH after the last session ended (the scp of the results), other "
        f"IP frames: {len(other)}"
        + (f" {[tuple(r.values())[1:] for r in other[:5]]}" if other else ""),
    )

    # CPU of the server program, from /proc.
    samples = sampler.samples if sampler else []
    used = common.cpu_between(samples, first, last, TICKS) if sessions and last else None
    whole = (samples[-1][1] - samples[0][1]) / TICKS if len(samples) > 1 else None
    report.verdict(
        "SV7",
        bool(samples) and whole is not None,
        f"CPU time of the server program (pid {run.pid}, /proc/PID/stat, utime + stime), read "
        "once a second: "
        + (
            f"{whole:.1f} s over {samples[-1][0] - samples[0][0]:.0f} s of the run"
            if whole is not None
            else "no readings"
        )
        + (
            f"; {used:.1f} s between the first session start and the last end "
            f"({last - first:.0f} s, {100 * used / max(last - first, 1):.0f} % of a core)"
            if used is not None
            else ""
        ),
    )
    with (out / "cpu-samples.tsv").open("w") as handle:
        handle.write("epoch\tserver_ticks\tvm_busy_ticks\tvm_all_ticks\n")
        for row in samples:
            handle.write(
                "\t".join(f"{x:.3f}" if isinstance(x, float) else str(x) for x in row) + "\n"
            )
    # A capture that was stopped by the packet limit has had a burst of large frames at the end;
    # what it lost then is after phase A, and phase A is counted exactly (SV3, SV5; X10).
    # One that was not limited must have lost nothing: it proves that nothing else was there.
    cap = {c.name: c for c in run.captures}
    incomplete = [
        name
        for name, c in cap.items()
        if c.counts.get("dropped by kernel") and (not c.limit or c.counts["captured"] < c.limit)
    ]
    report.verdict(
        "SV8",
        not incomplete and all(c.counts.get("captured", 0) > 0 for c in cap.values()),
        "captures: "
        + ", ".join(
            f"{n} {c.counts.get('captured')} captured"
            + (f" (limit {c.limit})" if c.limit else " (no limit)")
            + f", {c.counts.get('dropped by kernel')} dropped"
            for n, c in cap.items()
        )
        + (f"; LOST FRAMES IN: {incomplete}" if incomplete else "")
        + f"; iperf3 at the baseline server: {len(base_accepted)} connections from "
        f"{sorted({ip for ip, _ in base_accepted})}",
    )

    # The firewall of the server counted what the sessions counted: every packet that the client put
    # into the tunnel went to the LAN, and nothing else was forwarded or dropped.
    counts = run.firewall[0] if run.firewall else {}
    if run.firewall:
        (out / "firewall-counters.json").write_text(run.firewall[1])
    sent = sum(s.from_client.packets for s in sessions if s.from_client)
    through = counts.get("client to LAN", -1)
    rule_other = {
        name: counts.get(name, -1)
        for name in (
            "everything else that would be forwarded",
            "tunnel: everything else to the server",
            "tunnel address only through the tunnel",
        )
    }
    report.verdict(
        "SV9",
        bool(counts) and through == sent and all(n == 0 for n in rule_other.values()),
        f"the counters of the server's firewall (table busvpn, read before the units stopped): "
        f"'client to LAN' {through} packets, the sessions counted {sent} from the client: "
        "every packet that the client sent through the tunnel was forwarded to the LAN"
        + f"; the rules for everything else counted {rule_other} (expected 0 each)"
        if counts
        else "the table busvpn was not there to read: the firewall of the server did not run",
    )

    # What the run leaves behind.
    states = run.target.units()
    changed = [key for key in before if before[key] != after[key]]
    (out / "system-before.txt").write_text("".join(f"$ {k}\n{v}\n" for k, v in before.items()))
    (out / "system-after.txt").write_text("".join(f"$ {k}\n{v}\n" for k, v in after.items()))
    report.verdict(
        "SF1",
        all(state in ("inactive", "unknown") for state in states.values())
        and not run.target.alive(),
        f"the server and the LAN host are stopped: {states}",
    )
    report.verdict(
        "SF2",
        not changed,
        "the system is as it was before the run (ip -br link, ip -4 -br addr, ip route, "
        "ip -4 rule, "
        "ip_forward, nft list ruleset, ip netns list, listening sockets, NetworkManager's "
        "connection list; system-before.txt and system-after.txt)"
        if not changed
        else "THE SYSTEM CHANGED: "
        + "; ".join(f"{key}:\n{diff_text(before[key], after[key])}" for key in changed),
    )
    stray = common.running(("iperf3",)) | (common.running(("tcpdump",)) - run.tcpdump_before)
    report.verdict(
        "SF3",
        not stray,
        "no iperf3 and no tcpdump of this run is left (both iperf3 servers and three captures were "
        "started)"
        if not stray
        else f"LEFT RUNNING: pids {sorted(stray)}",
    )
    report.say()
    for note in run.notes:
        report.say(f"NOTE  {note}")
    json.dump(
        {
            "client_ip": o.client_ip,
            "client_name": o.client_name,
            "tunnel_client": o.tunnel_client,
            "started": run.started,
            "ended": ended,
            "sessions": [
                s.__dict__ | {"to_client": str(s.to_client), "from_client": str(s.from_client)}
                for s in sessions
            ],
            "baseline_ping_requests": len(echo_request),
            "marker_requests": len(requests),
            "marker_replies": len(replies),
            "iperf3_lan_accepted": len(accepted),
            "iperf3_baseline_accepted": len(base_accepted),
        },
        (out / "results.json").open("w"),
        indent=1,
    )


def diff_text(old: str, new: str) -> str:
    gone = [f"  - {line}" for line in old.splitlines() if line not in new.splitlines()]
    came = [f"  + {line}" for line in new.splitlines() if line not in old.splitlines()]
    return "\n".join([*gone, *came]) or "  (order or blanks)"


# ---- the command line --------------------------------------------------------------------------


def parse_args(argv: list[str]) -> argparse.Namespace:
    p = argparse.ArgumentParser(
        description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter
    )
    p.add_argument("command", choices=("run", "check"))
    add = p.add_argument
    add(
        "--label",
        default=datetime.now().strftime("%Y%m%d-%H%M%S"),
        help="the run is kept in runs/LABEL/server",
    )
    add("--out", type=Path, help="keep the results here instead of runs/LABEL/server")
    add("--client-ip", default="192.168.56.20", help="the client VM (%(default)s)")
    add("--client-name", default="bus-client", help="its certificate name (%(default)s)")
    add(
        "--server-ip",
        default="192.168.56.10",
        help="this VM on the host-only network (%(default)s)",
    )
    add("--wan-if", default="enp0s8", help="its interface (%(default)s)")
    add("--lan-if", default="lan0", help="the interface towards the LAN host (%(default)s)")
    add("--lan-ns", default="busvpn-lan", help="the namespace of the LAN host (%(default)s)")
    add("--lan-host", default="10.10.20.2", help="the LAN host (%(default)s)")
    add("--tunnel-client", default="10.10.10.2", help="the client's tunnel address (%(default)s)")
    add(
        "--tar-dir",
        type=Path,
        help="where scp puts the tar of the client script (default: home of the sudo user)",
    )
    add("--marker-pings", type=int, default=10, help="pings of the marker test (%(default)s)")
    add("--timeout-min", type=float, default=30.0, help="stop by itself after this (%(default)s)")
    add("--capture-packets", type=int, default=4000, help="packets of the two limited captures")
    add("--break", dest="break_", choices=sorted(BREAKS), metavar="NAME", help="; ".join(BREAKS))
    o = p.parse_args(argv)
    o.out = o.out or HERE / "runs" / o.label / "server"
    if o.tar_dir is None:
        user = os.environ.get("SUDO_USER")
        o.tar_dir = Path(pwd.getpwnam(user).pw_dir) if user else Path.home()
    sudo = os.environ.get("SUDO_UID"), os.environ.get("SUDO_GID")
    o.chown = (int(sudo[0]), int(sudo[1] or 0)) if sudo[0] else None
    return o


def interrupt(stop: threading.Event) -> Any:
    """The first signal ends the run through its `finally`; later ones are ignored, so that the
    cleanup is not cut off half way and the units do not stay running."""

    def handler(signum: int, frame: FrameType | None) -> None:
        for number in SIGNALS:
            signal.signal(number, signal.SIG_IGN)
        stop.set()

    return handler


def main() -> int:
    o = parse_args(sys.argv[1:])
    target = SystemdTarget(o)
    if o.command == "check":
        problems = preflight(o, target, real=True)
        print(f"units: {target.units()}; results would go to {o.out}")
        # The journal parser against the real journal of the last 7 days: reads only.
        past = common.server_sessions(target.log(time.time() - 7 * 86400))
        if past:
            last = past[-1]
            print(
                f"journal of the last 7 days: {len(past)} session(s); the last was "
                f"{last.name!r} from {last.address} at "
                f"{time.strftime('%Y-%m-%d %H:%M:%S', time.localtime(last.started))}, "
                f"{last.ended - last.started:.0f} s, to client "
                f"{last.to_client.text() if last.to_client else '?'}"
            )
        else:
            print("journal of the last 7 days: no session")
        print("READY for `run`" if not problems else "NOT READY: " + "; ".join(problems))
        return 0 if not problems else 2
    if o.out.exists() and any(o.out.iterdir()):
        print(f"{o.out} exists and is not empty; choose another --label", file=sys.stderr)
        return 2
    stop = threading.Event()
    for number in SIGNALS:
        signal.signal(number, interrupt(stop))
    return serve(o, target, stop)


if __name__ == "__main__":
    sys.exit(main())
