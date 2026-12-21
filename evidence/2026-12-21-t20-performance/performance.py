#!/usr/bin/env python3
"""T20: what the tunnel costs (R11, D24). Namespace lab on one VM, not a network measurement.

    .venv/bin/python -B evidence/2026-12-21-t20-performance/performance.py [--label NAME] [--quick]
    .venv/bin/python -B evidence/2026-12-21-t20-performance/performance.py --summarize runs/NAME

Client, server, LAN host and iperf3 all run on the 2 CPUs of one VM and share them. The figures
are lab figures and not network figures. The CPU table says how busy the programs were; this
script does not claim that the CPU is what limits the speed. Every table says it is a lab figure.

One run is one cold start of the lab (down, up, check), one server with the firewall of
deploy/server-net.sh, and these measurements. Two paths are compared:

  tunnel    client -> tun0 -> busvpn client -> TLS over the WAN -> busvpn server -> LAN host
            (10.10.20.2, iperf3 in vl-lan)
  baseline  client -> WAN -> the server's WAN address 203.0.113.2 (iperf3 in vl-server)

  reference   `openssl speed` with the cipher of the tunnel: how fast OpenSSL alone encrypts on this
              VM, to set next to the CPU of the Python loop (not a check)
  setup       the client from the start of its command to the line "connected", with and without a
              capture that gives the handshake on the wire
  throughput  iperf3 in both directions, with the CPU time of both busvpn processes
  latency     ping, and ping while iperf3 runs
  loss        iperf3 with 10 ms delay and 0, 0.5, 1 and 2 % loss in each direction of the WAN, for
              Plan.loss_seconds (40 s: a run of 10 s showed only the start of the slow-down)

Nothing is captured while iperf3 runs. Whether a run went through the tunnel is read from counters:
tun0 and eth0 of the client, the kernel's counters of the TCP connection to port 8443 (ss) and the
statistics of the netem qdiscs. The script prints one line per check, PASS or FAIL, and keeps what
it measured in runs/<label>/ (verdicts.txt, summary.md, runs.json, raw/). Exit code 0: every check
passed. 1: a check failed. 2: the run itself broke, so nothing was proven.

  L1  the lab starts cold and its own check says that the LAN is private
  C0  without the client program iperf3 cannot reach the LAN host, and the reason is a timeout
  R1  every tunnel run went through the tunnel (counters of tun0 and of the connection to 8443)
  R2  every baseline run stayed out of it (tun0 did not move) and went through eth0
  R3  the loss really took effect: each of the two netem qdiscs (towards the client and towards
      the server) dropped about as many packets as were set, within 50 % of the setting
  R4  no run failed silently: an iperf3 error is a FAIL and is never counted as 0. The idle ping
      must be answered in full. The loaded ping fails only if the tool failed (no output, no reply
      at all): requests that tun0 drops while iperf3 fills it are a result, shown as answered of
      sent in the latency table, because the drop at tun0 is the intended backpressure (link.py)
  R5  the CPU time that is read belongs to the busvpn programs (busy in the tunnel runs, idle in
      the baseline runs)
  R6  the VM was quiet when each run started
  S1  every start of the client reached "connected", and the handshake is found in the capture of
      each start that had one
  G1  not a check but a control note: what netem does with the offloading of the devices left on
  C1  to C3  nothing is left behind: the PKI, the namespaces, the real system

--quick is one short run of everything, to see that the script works. Its numbers are no evidence.
--break NAME damages the setup on purpose, to show that the checks can fail (see BREAKS).
"""

from __future__ import annotations

import argparse
import fcntl
import json
import math
import os
import platform
import re
import secrets
import shlex
import shutil
import signal
import ssl
import subprocess
import sys
import tempfile
import time
from collections.abc import Callable
from dataclasses import asdict, dataclass, field
from datetime import datetime
from pathlib import Path
from types import FrameType
from typing import Any, TextIO

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
sys.path.insert(0, str(ROOT / "tests"))
sys.path.insert(0, str(HERE))

import pytest  # noqa: E402  (the harness reports its failures through pytest.fail)
from conftest import Pki  # noqa: E402
from integration.harness import (  # noqa: E402
    CLIENT_READY,
    CLIENT_WAN,
    LAN_HOST,
    LOCK_FILE,
    PORT,
    SERVER_WAN,
    SESSION_ENDED,
    Lab,
    Program,
    remove_lab,
    sudo_lab,
    wait_until,
)
from integration.tools import Pcap, PingResult, logged_at, ping_command  # noqa: E402
from summarize import DELAY_MS, LABEL, LOSS, dropped_share, summary_text  # noqa: E402

# The two paths: where iperf3 listens, and the address that the client connects to.
PATHS = {"tunnel": ("lan", LAN_HOST), "baseline": ("server", SERVER_WAN)}
TICKS = os.sysconf("SC_CLK_TCK")
IPERF_PORT = 5201
# The first interval of an iperf3 report, as in tests/integration/test_load.py.
FIRST_INTERVAL = r"0\.00-(?:0\.9\d|1\.\d+)"

LOCK_WAIT = 120.0  # seconds that a run waits for the lock of the lab (lab/.lock)
# The first of these signals ends the run through its `finally`; from then on all are ignored, so
# that a second one cannot stop the cleanup half way (it would leave the PKI and the lab behind).
SIGNALS = (signal.SIGINT, signal.SIGTERM, signal.SIGHUP)
NETEM_LIMIT = 100_000  # packets; the default of 1000 would drop at the speed of the baseline path
LOSS_BAND = 0.5  # drops of each qdisc may differ from the setting by this share of the setting
QUIET = 0.05  # the VM may be this busy (of all CPUs) when a run starts
# What the server sends after the client's Finished is the WELCOME frame in one TLS record:
# 5 (record header) + 3 (frame header) + 12 (WELCOME) + 1 (content type) + 16 (AEAD tag).
WELCOME_RECORD = 37
CAPTURE_FIELDS = (
    "frame.number",
    "frame.time_epoch",
    "ip.src",
    "tcp.flags",
    "tcp.len",
    "tls.handshake.type",
)

# `--break`: each damages one thing, and the check named here has to turn FAIL.
BREAKS = {
    "tunnel-bypass": "the 'tunnel' runs go to the server's WAN address and never enter tun0 (R1)",
    "baseline-through-tunnel": "the 'baseline' runs go to the LAN host, through the tunnel (R2)",
    "loss-not-applied": "netem is set up without the loss, but the script says there is some (R3)",
    "iperf-error": "the first tunnel run asks for a port where nobody listens (R4)",
    "cpu-wrong-pid": "the CPU is read from the sudo around each program, not the program (R5)",
    "loss-one-side": "netem drops packets towards the client only, none towards the server (R3)",
    "busy-vm": "a program burns one CPU of the VM during the throughput series (R6)",
}


@dataclass(frozen=True)
class Plan:
    runs: int  # repetitions of every point
    seconds: int  # length of an iperf3 run
    pings: int  # echo requests of a latency run
    load_pings: int  # echo requests while iperf3 runs
    setup_runs: int  # starts of the client, with and without a capture
    loss_seconds: int  # length of an iperf3 run in the loss series
    cipher_seconds: int  # `openssl speed` runs this long for each of its six block sizes

    @property
    def load_seconds(self) -> int:
        """iperf3 runs for longer than the ping: the ping starts after its first second."""
        return math.ceil(self.load_pings * 0.2) + 4


FULL = Plan(
    runs=5, seconds=10, pings=100, load_pings=40, setup_runs=10, loss_seconds=40, cipher_seconds=3
)
QUICK = Plan(
    runs=1, seconds=3, pings=10, load_pings=10, setup_runs=2, loss_seconds=3, cipher_seconds=1
)


# ---- what is measured ----------------------------------------------------------------------------


@dataclass
class Run:
    """One iperf3 run, with the counters around it."""

    series: str  # throughput, loaded, loss, loss-gso-on
    path: str
    direction: str  # fwd: the client sends; rev: the client receives (iperf3 -R)
    loss: float  # percent in each direction of the WAN
    index: int
    command: str
    raw: str  # the file in raw/ with iperf3's JSON
    error: str = ""
    mbit: float = 0.0  # what arrived, according to iperf3
    payload: int = 0  # bytes that arrived
    retransmits: int = -1  # of the sending iperf3, -1: not reported
    # What the sender of iperf3's own connection saw (the kernel's TCP_INFO). -1: not reported.
    rtt_mean_ms: float = -1.0
    rtt_max_ms: float = -1.0
    zero_seconds: int = -1  # intervals of one second in which not one byte was sent
    intervals: int = 0
    receiver_end: float = 0.0  # when the receiver had the last byte, seconds from the start
    wall: float = 0.0  # seconds between the two readings of the CPU
    ticks_client: int = 0  # CPU time of the two busvpn programs during that time
    ticks_server: int = 0
    vm_ticks: int = 0  # CPU time of the whole VM, same unit
    quiet: float = 0.0  # how busy the VM was just before the start
    tun: dict[str, int] = field(default_factory=dict)  # growth of the counters of tun0
    eth: dict[str, int] = field(default_factory=dict)  # of eth0 of the client
    outer: dict[str, int] = field(default_factory=dict)  # of the TCP connection to port 8443
    netem: dict[str, int] = field(default_factory=dict)  # of the two netem qdiscs
    checks: dict[str, str] = field(default_factory=dict)  # id -> "" (passed) or what is wrong

    @property
    def name(self) -> str:
        where = f" loss {self.loss:g} %" if self.series.startswith("loss") else ""
        return f"{self.series} {self.path} {self.direction}{where} #{self.index}"


@dataclass
class PingRun:
    series: str  # idle, loaded
    path: str
    index: int
    command: str = ""
    raw: str = ""
    sent: int = 0
    received: int = 0
    rtts: list[float] = field(default_factory=list)  # milliseconds, one per reply
    summary: dict[str, float] = field(default_factory=dict)  # ping's own min, avg, max, mdev
    tun: dict[str, int] = field(default_factory=dict)
    eth: dict[str, int] = field(default_factory=dict)
    quiet: float = 0.0
    checks: dict[str, str] = field(default_factory=dict)

    @property
    def name(self) -> str:
        return f"ping {self.series} {self.path} #{self.index}"


@dataclass
class SetupRun:
    kind: str  # plain, capture
    index: int
    launch_to_connected: float = 0.0  # seconds from the start of the command to the log line
    # From the capture, in seconds: the start of the command to the SYN, then the times of the
    # ServerHello and of the WELCOME record after the SYN, and WELCOME to the log line.
    wire: dict[str, float] = field(default_factory=dict)
    checks: dict[str, str] = field(default_factory=dict)

    @property
    def name(self) -> str:
        return f"setup {self.kind} #{self.index}"


# ---- the report and the state of the run ---------------------------------------------------------


@dataclass
class Report:
    out: Path
    results: list[tuple[str, bool]] = field(default_factory=list)

    def __post_init__(self) -> None:
        self._file = (self.out / "verdicts.txt").open("w")

    def say(self, text: str = "") -> None:
        print(text, flush=True)
        self._file.write(text + "\n")
        self._file.flush()

    def verdict(self, ident: str, ok: bool, text: str) -> None:
        self.results.append((ident, ok))
        self.say(f"{'PASS' if ok else 'FAIL'}  {ident:<3} {text}")

    def close(self) -> None:
        self._file.close()


@dataclass
class Env:
    lab: Lab
    report: Report
    plan: Plan
    raw: Path
    captures: Path
    broken: str | None
    commands: TextIO
    server: Program | None = None
    client: Program | None = None
    ended: int = 0  # sessions that the server has to have ended by now
    netem: bool = False  # the qdiscs on the router exist, so they are read
    iperf: list[Run] = field(default_factory=list)
    pings: list[PingRun] = field(default_factory=list)
    setups: list[SetupRun] = field(default_factory=list)
    reference: dict[str, Any] = field(default_factory=dict)  # `openssl speed`, see reference_cipher
    quiet_limit: float = 60.0  # seconds that a run waits for a quiet VM before it goes on

    def listener(self, path: str) -> tuple[str, str]:
        """(node, address) where iperf3 listens for a path. Two breakages swap the paths."""
        if self.broken == "tunnel-bypass" and path == "tunnel":
            path = "baseline"
        if self.broken == "baseline-through-tunnel" and path == "baseline":
            path = "tunnel"
        return PATHS[path]

    def vpn(self) -> dict[str, Program]:
        """The programs whose CPU time is read."""
        found = {"server": self.server, "client": self.client}
        return {name: program for name, program in found.items() if program is not None}

    def remember(self, raw: str, node: str, command: list[str]) -> None:
        """One line per raw file: which command in which node made it."""
        self.commands.write(f"{raw}\t{node}\t{shlex.join(command)}\n")
        self.commands.flush()


# ---- counters ------------------------------------------------------------------------------------


@dataclass
class Sample:
    """The counters at one moment: those of the kernel, the CPU times of the programs and the VM."""

    at: float  # time.monotonic() of the CPU readings
    ticks: dict[str, int]
    cpu: tuple[int, int]  # busy and all CPU ticks of the whole VM
    links: dict[str, dict[str, int]]  # the client's tun0 (if it exists) and eth0
    outer: dict[str, int] | None  # the connection to port 8443, None without a client
    netem: dict[str, int] | None


def proc_ticks(pid: int) -> int:
    """utime + stime of a process, all threads, in clock ticks (man 5 proc: fields 14 and 15)."""
    fields = Path(f"/proc/{pid}/stat").read_text().rsplit(")", 1)[1].split()
    return int(fields[11]) + int(fields[12])


def vm_cpu() -> tuple[int, int]:
    """(busy, all) CPU ticks of all CPUs of the VM, from /proc/stat. Steal counts as busy."""
    user, nice, system, idle, iowait, irq, softirq, steal = map(
        int, Path("/proc/stat").read_text().splitlines()[0].split()[1:9]
    )
    busy = user + nice + system + irq + softirq + steal
    return busy, busy + idle + iowait


def wait_quiet(limit: float = 60.0) -> float:
    """Wait until the whole VM has been at most 5 % busy for half a second (something else, such as
    other tests on the same machine, would spoil the run). Returns how busy it was in the last
    window. A value above QUIET means that it did not calm down within `limit` seconds."""
    deadline = time.monotonic() + limit
    while True:
        first = vm_cpu()
        time.sleep(0.5)  # the length of the window, not a wait for something
        last = vm_cpu()
        busy = (last[0] - first[0]) / max(1, last[1] - first[1])
        if busy <= QUIET or time.monotonic() >= deadline:
            return busy


def link_counters(item: dict[str, Any]) -> dict[str, int]:
    stats = item["stats64"]
    return {
        "rx_bytes": stats["rx"]["bytes"],
        "tx_bytes": stats["tx"]["bytes"],
        "rx_packets": stats["rx"]["packets"],
        "tx_packets": stats["tx"]["packets"],
    }


def parse_outer(text: str) -> dict[str, int] | None:
    """The counters of the one established TCP connection to the server's port, from `ss -tin`.
    None: there is none (the client is not running)."""
    lines = text.strip().splitlines()
    if not lines:
        return None
    if len(lines) != 2:
        raise RuntimeError(f"expected one connection to port {PORT}, ss printed:\n{text}")

    def number(name: str) -> int:
        found = re.search(rf"\b{name}:(\d+)", lines[1])  # \b: bytes_retrans is not retrans
        return int(found[1]) if found else 0

    retrans = re.search(r"\bretrans:\d+/(\d+)", lines[1])
    return {
        "port": int(lines[0].split()[-2].rsplit(":", 1)[1]),  # the client's port: tells a new one
        "acked": number("bytes_acked"),  # bytes of ours that the server has acknowledged
        "received": number("bytes_received"),
        "retrans": int(retrans[1]) if retrans else 0,  # segments sent again, in all
    }


def take(env: Env, *, procs_first: bool) -> Sample:
    """Read every counter. The CPU times need no sudo, so they are read last before a run and first
    after it: the window of the CPU is then the run and not the calls around it."""
    lab = env.lab
    # --break cpu-wrong-pid reads the sudo around each program, which uses no CPU.
    pids = {
        name: p.sudo_pid if env.broken == "cpu-wrong-pid" else p.pid
        for name, p in env.vpn().items()
    }

    def procs() -> tuple[float, dict[str, int], tuple[int, int]]:
        return time.monotonic(), {name: proc_ticks(pid) for name, pid in pids.items()}, vm_cpu()

    if procs_first:
        at, ticks, cpu = procs()
    shown = json.loads(lab.run("client", "ip", "-s", "-j", "link", "show").stdout)
    links = {i["ifname"]: link_counters(i) for i in shown if i["ifname"] in ("tun0", "eth0")}
    ss = lab.run("client", "ss", "-tinH", "state", "established", f"( dport = :{PORT} )").stdout
    outer = parse_outer(ss)
    netem = None
    if env.netem:
        qdiscs = json.loads(lab.run("wan", "tc", "-s", "-j", "qdisc", "show").stdout)
        qdiscs = [q for q in qdiscs if q["dev"] in ("c0", "s0")]
        if len(qdiscs) != 2 or any(q["kind"] != "netem" for q in qdiscs):
            raise RuntimeError(f"expected netem on c0 and s0 of the router, found: {qdiscs}")
        # bytes and packets are what passed, drops what netem threw away
        netem = {key: sum(q[key] for q in qdiscs) for key in ("bytes", "packets", "drops")}
        for q in qdiscs:  # and each qdisc alone: loss on one side only must not pass (R3)
            netem[f"{q['dev']}_packets"] = q["packets"]
            netem[f"{q['dev']}_drops"] = q["drops"]
    if not procs_first:
        at, ticks, cpu = procs()
    return Sample(at, ticks, cpu, links, outer, netem)


def grown(before: dict[str, int] | None, after: dict[str, int] | None) -> dict[str, int]:
    """after - before for every counter. Empty if one is missing, or if it is not the same TCP
    connection (another port): the checks then say that there is nothing to compare."""
    if before is None or after is None or before.get("port") != after.get("port"):
        return {}
    return {key: after[key] - value for key, value in before.items() if key != "port"}


# ---- the programs --------------------------------------------------------------------------------


def start_client(env: Env) -> None:
    env.client = env.lab.client()


def stop_client(env: Env) -> None:
    """Ctrl+C of the client, and wait until the server has seen the end of that session."""
    client, env.client = env.client, None
    server = env.server
    assert server is not None
    if client is None:
        return
    code = client.stop()
    if code != 0:
        raise RuntimeError(client.failure_text(f"the client ended with {code}, not 0"))
    env.ended += 1
    wait_until(
        f"the server to end session {env.ended}",
        lambda: len(re.findall(SESSION_ENDED, server.log)) >= env.ended,
    )


def alive(env: Env) -> None:
    """A program that died during a run would make the numbers meaningless."""
    for program in env.vpn().values():
        if not program.alive:
            raise RuntimeError(program.failure_text(f"{program.name} ended during the run"))


def iperf_server(env: Env, node: str, address: str) -> Program:
    """A server for one test (-1): it ends by itself when the test is over, and every run starts
    with a server that has no history."""
    command = ["iperf3", "-s", "-1", "-B", address, "--forceflush"]
    return env.lab.start(node, f"iperf3 server in {node}", command, ready=r"Server listening")


def end_server(server: Program, patience: float = 3.0) -> None:
    """A server for one test ends by itself when the test is over. One whose client never
    connected still waits: it is stopped after `patience` seconds."""
    deadline = time.monotonic() + patience
    while server.alive and time.monotonic() < deadline:
        time.sleep(0.05)  # until the condition, `server.alive`, is false
    if server.alive:
        try:
            server.stop()
        except pytest.fail.Exception:
            if server.alive:  # it may have ended between the check and the signal
                raise


def start_iperf(command: list[str], seconds: int) -> subprocess.Popen[str]:
    """iperf3 as root in the client's node. `timeout` inside the node ends it if it hangs."""
    full = [*sudo_lab("exec", "client"), "timeout", "-k", "3", str(seconds + 30), *command]
    return subprocess.Popen(
        full,
        stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )


def read_iperf(stdout: str, stderr: str, code: int) -> tuple[dict[str, Any], str]:
    """(JSON, error). An error is never a result of 0: the run is kept with its reason."""
    try:
        data: dict[str, Any] = json.loads(stdout)
    except ValueError:
        return {}, f"iperf3 printed no JSON (exit code {code}): {stderr.strip()[:200]}"
    if "error" in data:
        return data, f"iperf3 says: {data['error']}"
    if code != 0:
        return data, f"iperf3 exit code {code}: {stderr.strip()[:200]}"
    if data.get("end", {}).get("sum_received", {}).get("bytes", 0) <= 0:
        return data, "iperf3 reports no bytes received"
    return data, ""


# ---- one iperf3 run ------------------------------------------------------------------------------


def measure(
    env: Env,
    series: str,
    path: str,
    direction: str,
    index: int,
    loss: float = 0.0,
    ping_count: int = 0,
) -> Run:
    """One iperf3 run on a path with the counters around it. With ping_count the ping of the
    loaded series runs next to it, from the end of the first second."""
    lab, plan = env.lab, env.plan
    node, address = env.listener(path)
    seconds = plan.load_seconds if ping_count else plan.seconds
    if series.startswith("loss"):
        seconds = plan.loss_seconds
    port = IPERF_PORT
    if env.broken == "iperf-error" and (series, path, direction, index) == (
        "throughput",
        "tunnel",
        "fwd",
        1,
    ):
        port = 5999  # nobody listens there
    where = f"-loss{loss:g}" if series.startswith("loss") else ""
    raw = f"iperf3-{series}-{path}-{direction}{where}-{index:02d}.json"
    command = ["iperf3", "-c", address, "-t", str(seconds), "-J"]
    command += ["-R"] if direction == "rev" else []
    command += ["-p", str(port)] if port != IPERF_PORT else []
    run = Run(series, path, direction, loss, index, shlex.join(command), raw)

    server = iperf_server(env, node, address)
    try:
        run.quiet = wait_quiet(env.quiet_limit)
        before = take(env, procs_first=False)
        env.remember(raw, "client", command)
        client = start_iperf(command, seconds)
        ping = None
        if ping_count:
            server.wait_for(rf"\]\s+{FIRST_INTERVAL}\s+sec", timeout=20)  # the load is at speed
            ping = lab.start_ping("client", address, ping_count)
        stdout, stderr = client.communicate(timeout=seconds + 60)
        after = take(env, procs_first=True)
        alive(env)
        if ping:
            command = ping_command(address, ping_count, 56, 0.2, 2.0, None)
            loaded = PingRun("loaded", path, index)
            read_ping(env, loaded, lab.ping_result(ping), command)
            loaded.checks["R4"] = no_reply_at_all(loaded)
            show_ping(env, loaded)
    finally:
        end_server(server)

    (env.raw / raw).write_text(stdout)
    if stderr.strip():
        (env.raw / f"{raw}.stderr").write_text(stderr)
    data, run.error = read_iperf(stdout, stderr, client.returncode)
    if not run.error:
        received = data["end"]["sum_received"]
        run.mbit = received["bits_per_second"] / 1e6
        run.payload = received["bytes"]
        run.retransmits = data["end"]["sum_sent"].get("retransmits", -1)
        inner_view(run, data)
    run.wall = after.at - before.at
    run.ticks_client = after.ticks.get("client", 0) - before.ticks.get("client", 0)
    run.ticks_server = after.ticks.get("server", 0) - before.ticks.get("server", 0)
    run.vm_ticks = after.cpu[0] - before.cpu[0]
    run.tun = grown(before.links.get("tun0"), after.links.get("tun0"))
    run.eth = grown(before.links.get("eth0"), after.links.get("eth0"))
    run.outer = grown(before.outer, after.outer)
    run.netem = grown(before.netem, after.netem)
    judge(run)
    env.iperf.append(run)
    show_run(env, run)
    return run


def inner_view(run: Run, data: dict[str, Any]) -> None:
    """What the sender of iperf3's connection saw: the round trip of its TCP connection (mean and
    largest, microseconds in the JSON, the kernel's own figures), the seconds in which it sent not
    one byte, and when the receiver had the last byte. 0 or no value there means "not reported"
    (the receiving end of a -R run has no round trip)."""
    stream = data["end"]["streams"][0]
    sender = stream["sender"]
    run.rtt_mean_ms = sender["mean_rtt"] / 1000 if sender.get("mean_rtt") else -1.0
    run.rtt_max_ms = sender["max_rtt"] / 1000 if sender.get("max_rtt") else -1.0
    seconds = [interval["sum"]["bytes"] for interval in data.get("intervals", [])]
    run.zero_seconds = seconds.count(0)
    run.intervals = len(seconds)
    run.receiver_end = float(stream["receiver"]["end"])


def judge(run: Run) -> None:
    """The checks that make one run trustworthy. An entry of run.checks is "" if it passed, else
    what is wrong. Whether a run went through the tunnel is judged by what it was meant to do
    (its path), never by where the breakages sent it."""
    checks = run.checks
    checks["R4"] = run.error
    checks["R6"] = "" if run.quiet <= QUIET else f"the VM was {run.quiet:.0%} busy at the start"
    if run.error:
        return
    if run.path == "tunnel":
        checks["R1"] = went_through_tunnel(run.tun, run.outer, run.payload, run.direction == "fwd")
    else:
        checks["R2"] = stayed_out_of_tunnel(run.tun, run.outer, run.eth, run.payload)
    if run.series == "throughput":
        busy = {"client": run.ticks_client, "server": run.ticks_server}
        checks["R5"] = cpu_sane(run.path, busy, run.wall)
    if run.series == "loss":
        checks["R3"] = loss_took_effect(run.loss, run.netem, run.payload)


def went_through_tunnel(tun: dict[str, int], outer: dict[str, int], payload: int, fwd: bool) -> str:
    """R1. The data crossed tun0 in its direction, and the TCP connection to port 8443 carried at
    least as many bytes. The kernel's counters include the headers, so they exceed iperf3's
    payload; they cannot be smaller."""
    if not tun:
        return "tun0 does not exist"
    if not outer:
        return f"no TCP connection to port {PORT} (or a new one) to compare"
    side = "tx" if fwd else "rx"  # the tx of tun0 is what the client program reads from it
    key = "acked" if fwd else "received"
    problems = []
    if tun[f"{side}_bytes"] < payload:
        problems.append(f"tun0 {side} grew by {tun[f'{side}_bytes']} bytes, iperf3 moved {payload}")
    if outer[key] < payload:
        problems.append(f"port {PORT} carried {outer[key]} bytes ({key}), iperf3 moved {payload}")
    return "; ".join(problems)


def stayed_out_of_tunnel(
    tun: dict[str, int], outer: dict[str, int], eth: dict[str, int], payload: int
) -> str:
    """R2. tun0 did not move at all, the connection to port 8443 carried only keepalives, and the
    bytes did cross eth0."""
    if not tun:
        return "tun0 does not exist, so there is nothing to compare"
    problems = []
    if any(tun.values()):
        problems.append(f"tun0 counted {tun}")
    kept = outer.get("acked", 0) + outer.get("received", 0)
    if kept > 4096:  # a keepalive is 25 bytes every 5 s
        problems.append(f"the connection to port {PORT} carried {kept} bytes")
    wan = eth.get("rx_bytes", 0) + eth.get("tx_bytes", 0)
    if wan < payload:
        problems.append(f"eth0 counted {wan} bytes, iperf3 moved {payload}")
    return "; ".join(problems)


def cpu_sane(path: str, ticks: dict[str, int], wall: float) -> str:
    """R5. The CPU time that is read belongs to the programs: busy while the tunnel carries data at
    full speed, idle while the baseline does."""
    percent = {name: 100 * n / TICKS / wall for name, n in ticks.items()}
    text = ", ".join(f"{name} {value:.1f} %" for name, value in percent.items())
    if path == "tunnel" and min(percent.values()) < 20:
        return (
            f"a busvpn program was below 20 % of a core while the tunnel ran at full speed: {text}"
        )
    if path == "baseline" and max(percent.values()) > 5:
        return f"a busvpn program was above 5 % of a core during the baseline: {text}"
    return ""


def loss_took_effect(loss: float, netem: dict[str, int], payload: int) -> str:
    """R3. The qdiscs carried the traffic. At 0 % neither dropped anything. Above 0 % each of the
    two (towards the client and towards the server) dropped about as many packets as were set:
    within LOSS_BAND of the setting, or within 4 standard deviations of a binomial count if that
    is wider (a short run sees few packets). Each alone, so that loss on one side cannot pass."""
    if not netem:
        return "no statistics of the netem qdiscs"
    if netem["bytes"] < payload:
        return f"the qdiscs passed {netem['bytes']} bytes, iperf3 moved {payload}"
    problems = []
    for device in ("c0", "s0"):
        drops, passed = netem[f"{device}_drops"], netem[f"{device}_packets"]
        seen = passed + drops
        expected = seen * loss / 100
        if loss == 0:
            if drops:
                problems.append(f"{device} dropped {drops} packets at a setting of 0 %")
            continue
        if drops == 0:
            problems.append(
                f"{device} dropped nothing of {seen} packets at a setting of {loss:g} %"
            )
            continue
        half = max(LOSS_BAND * expected, 4 * math.sqrt(expected))
        if not expected - half <= drops <= expected + half:
            got = f"{100 * drops / seen:.2f} % ({drops} of {seen})"
            problems.append(f"{device} dropped {got}, the setting is {loss:g} %")
    return "; ".join(problems)


def show_run(env: Env, run: Run) -> None:
    cpu = ""
    if run.series == "throughput" and run.wall:
        client = 100 * run.ticks_client / TICKS / run.wall
        server = 100 * run.ticks_server / TICKS / run.wall
        cpu = f"  cpu client {client:3.0f} % server {server:3.0f} %"
    retransmits = f"  retransmits {run.retransmits}" if run.retransmits >= 0 else ""
    inner = ""
    if run.series.startswith("loss") and run.rtt_mean_ms >= 0:
        inner = f"  inner rtt {run.rtt_mean_ms:.0f} ms, {run.zero_seconds} s without data"
    result = f"{run.mbit:8.1f} Mbit/s" if not run.error else "     (no result)"
    env.report.say(f"  {run.name:<44}{result}{retransmits}{cpu}{inner}")
    for ident, text in run.checks.items():
        if text:
            env.report.say(f"      problem {ident}: {text}")


# ---- ping ----------------------------------------------------------------------------------------

_RTT_LINE = re.compile(r"rtt min/avg/max/mdev = ([\d.]+)/([\d.]+)/([\d.]+)/([\d.]+) ms")
_RTT_REPLY = re.compile(r"time=([\d.]+) ms")


def read_ping(env: Env, run: PingRun, result: PingResult, command: list[str]) -> None:
    """Keep the output of one ping and read it: the round trip of every reply and ping's own
    summary line (min, avg, max and mdev, the mean deviation)."""
    run.sent, run.received = result.sent, result.received
    run.rtts = [float(ms) for ms in _RTT_REPLY.findall(result.output)]
    found = _RTT_LINE.search(result.output)
    if found:
        names = ("min", "avg", "max", "mdev")
        run.summary = dict(zip(names, map(float, found.groups()), strict=True))
    run.command = shlex.join(command)
    run.raw = f"ping-{run.series}-{run.path}-{run.index:02d}.txt"
    (env.raw / run.raw).write_text(f"$ {run.command}\n{result.output}")
    env.remember(run.raw, "client", command)
    env.pings.append(run)


def measure_ping(env: Env, path: str, index: int) -> None:
    """ping -c N -i 0.2 from the client on a path; the counters tell which way it went."""
    lab, plan = env.lab, env.plan
    address = env.listener(path)[1]
    run = PingRun("idle", path, index)
    run.quiet = wait_quiet(env.quiet_limit)
    before = take(env, procs_first=False)
    result = lab.ping("client", address, plan.pings, interval=0.2)
    after = take(env, procs_first=True)
    alive(env)
    run.tun = grown(before.links.get("tun0"), after.links.get("tun0"))
    run.eth = grown(before.links.get("eth0"), after.links.get("eth0"))
    read_ping(env, run, result, ping_command(address, plan.pings, 56, 0.2, 1.0, None))
    judge_ping(run)
    show_ping(env, run)


def show_ping(env: Env, run: PingRun) -> None:
    stat = (
        f"avg {run.summary['avg']:.3f} ms  mdev {run.summary['mdev']:.3f} ms"
        if run.summary
        else "(no summary)"
    )
    env.report.say(f"  {run.name:<44}{stat}  {run.received}/{run.sent} answered")
    for ident, text in run.checks.items():
        if text:
            env.report.say(f"      problem {ident}: {text}")


def unanswered(run: PingRun) -> str:
    """R4 for the idle ping: every request must have been answered."""
    if run.received == run.sent:
        return ""
    return f"{run.sent - run.received} of {run.sent} requests got no answer"


def no_reply_at_all(run: PingRun) -> str:
    """R4 for the loaded ping. While iperf3 fills the tunnel, tun0 drops what does not fit
    (backpressure by design), so a lost request is a result and not a failure: the table shows
    answered of sent. The check fails only if the tool failed: nothing sent, no reply at all, or no
    summary line to read the round trips from. (A ping without any statistics ends the run.)"""
    if run.sent == 0:
        return "ping sent no request"
    if run.received == 0:
        return f"none of {run.sent} requests got an answer"
    if not run.summary:
        return "ping printed replies but no summary line"
    return ""


def judge_ping(run: PingRun) -> None:
    """The idle ping is judged like an iperf3 run: it went through the tunnel or it did not."""
    checks = run.checks
    checks["R4"] = unanswered(run)
    checks["R6"] = "" if run.quiet <= QUIET else f"the VM was {run.quiet:.0%} busy at the start"
    if run.path == "tunnel":
        if not run.tun:
            checks["R1"] = "tun0 does not exist"
        else:
            # tx of tun0 is what the client sends into it, rx what it gets back
            short = run.tun["tx_packets"] < run.sent or run.tun["rx_packets"] < run.received
            checks["R1"] = (
                f"tun0 counted {run.tun}, ping sent {run.sent} and got {run.received}"
                if short
                else ""
            )
    elif not run.tun:
        checks["R2"] = "tun0 does not exist, so there is nothing to compare"
    elif any(run.tun.values()) or run.eth.get("tx_packets", 0) < run.sent:
        sent = run.eth.get("tx_packets", 0)
        checks["R2"] = f"tun0 counted {run.tun}, eth0 sent {sent} packets, ping sent {run.sent}"
    else:
        checks["R2"] = ""


# ---- the series ----------------------------------------------------------------------------------


def no_metrics(env: Env) -> None:
    """Linux keeps the slow start threshold of a closed TCP connection for the next one to the same
    address. A lossy run would then slow the next run down. Off in the namespaces of the lab."""
    for node in ("client", "server", "lan"):
        env.lab.run(node, "sysctl", "-qw", "net.ipv4.tcp_no_metrics_save=1")


def control_without_tunnel(env: Env) -> None:
    """C0. The LAN host cannot be reached without the client program: iperf3 says why. A refusal
    would mean that something answered, and `Network is unreachable` that the route is missing;
    the router drops these packets (a blackhole route), so the connection times out."""
    node, address = PATHS["tunnel"]
    server = iperf_server(env, node, address)
    command = ["iperf3", "-c", address, "-t", "1", "-J", "--connect-timeout", "1500"]
    try:
        done = env.lab.run("client", *command, check=False)
    finally:
        end_server(server, patience=0.0)
    (env.raw / "control-no-tunnel.json").write_text(done.stdout)
    env.remember("control-no-tunnel.json", "client", command)
    try:
        error = str(json.loads(done.stdout).get("error", "no error"))
    except ValueError:
        error = f"no JSON: {done.stdout[:100]} {done.stderr[:100]}"
    env.report.verdict(
        "C0",
        "Connection timed out" in error,
        f"before the client starts, `iperf3 -c {address}` fails with a timeout (expected, the "
        f"packets are dropped): '{error}'",
    )


def parse_speed(text: str) -> dict[str, float]:
    """The row of the table that `openssl speed` prints last: {block size in bytes: kilobytes per
    second}, where a kilobyte is 1000 bytes. Empty if there is no such table."""
    lines = text.splitlines()
    for number, line in enumerate(lines):
        sizes = re.findall(r"(\d+) bytes", line) if line.startswith("type") else []
        for row in lines[number + 1 :] if sizes else []:
            speeds = re.findall(r"(\d+(?:\.\d+)?)k\b", row)
            if len(speeds) == len(sizes):
                return {size: float(speed) for size, speed in zip(sizes, speeds, strict=True)}
    return {}


def reference_cipher(env: Env) -> None:
    """How fast OpenSSL alone encrypts with the cipher that the handshake negotiates (T19:
    TLS_AES_256_GCM_SHA384), in one process on an idle VM. It is set next to the CPU time of the
    Python loop to say whether the encryption is the bottleneck. Not a measurement of the VPN and
    not a check, but a failure of the command is an error of the run: it cannot go missing."""
    seconds = env.plan.cipher_seconds
    command = ["openssl", "speed", "-evp", "aes-256-gcm", "-seconds", str(seconds)]
    quiet = wait_quiet()
    done = subprocess.run(
        command,
        capture_output=True,
        text=True,
        timeout=6 * seconds + 60,
        stdin=subprocess.DEVNULL,
    )
    (env.raw / "openssl-speed.txt").write_text(
        f"$ {shlex.join(command)}\n{done.stdout}{done.stderr}"
    )
    env.remember("openssl-speed.txt", "host, outside the lab", command)
    kbytes = parse_speed(done.stdout + done.stderr) if done.returncode == 0 else {}
    if not kbytes:
        raise RuntimeError(
            f"openssl speed gave no table (exit {done.returncode}): {done.stderr[:200]}"
        )
    env.reference = {"command": shlex.join(command), "quiet": quiet, "kbytes": kbytes}
    cells = ", ".join(f"{size} bytes {0.008 * speed:.0f}" for size, speed in kbytes.items())
    env.report.say(f"  AES-256-GCM, one core, Mbit/s: {cells}")


def series_setup(env: Env) -> None:
    """How long the client needs from the start of its command to "connected", without a capture
    and with one. The capture gives the handshake on the wire and so splits the time in three."""
    lab, plan = env.lab, env.plan
    for kind in ("plain", "capture"):
        for index in range(1, plan.setup_runs + 1):
            run = SetupRun(kind, index)
            capture = lab.capture("client", "eth0") if kind == "capture" else None
            launched = time.time()
            start_client(env)
            client = env.client
            assert client is not None
            connected = logged_at(client, CLIENT_READY)
            run.launch_to_connected = connected - launched
            stop_client(env)
            run.checks["S1"] = ""
            if capture:
                name = f"setup-{index:02d}"
                path = env.captures / f"{name}.pcap"
                shutil.move(capture.stop().path, path)
                run.wire, run.checks["S1"] = wire_times(
                    env, Pcap(path, PORT), name, launched, connected
                )
            env.setups.append(run)
            text = f"{1000 * run.launch_to_connected:5.0f} ms from the start to 'connected'"
            if run.wire:
                parts = (
                    run.wire[key] * 1000
                    for key in ("launch_to_syn", "welcome", "welcome_to_connected")
                )
                text += "  = {:.0f} to the SYN + {:.1f} SYN to WELCOME + {:.1f} to the line".format(
                    *parts
                )
            env.report.say(f"  {run.name:<44}{text}")
            if run.checks["S1"]:
                env.report.say(f"      problem S1: {run.checks['S1']}")


def wire_times(
    env: Env, pcap: Pcap, name: str, launched: float, connected: float
) -> tuple[dict[str, float], str]:
    """The handshake as the client's eth0 saw it. Returns (times, problem). The times are seconds:
    from the start of the command to the SYN, then after the SYN the ServerHello, the client's
    answer (certificate, CertificateVerify, Finished) and the server's WELCOME, and from WELCOME
    to the line "connected". The problem is "" if all of them were found."""
    rows = pcap.rows(f"tcp.port=={PORT}", *CAPTURE_FIELDS)  # not ARP or IPv6 discovery
    command = f"tshark -r captures/{pcap.path.name} -n -d tcp.port=={PORT},tls "
    command += f"-Y tcp.port=={PORT} -T fields " + " ".join(f"-e {f}" for f in CAPTURE_FIELDS)
    frames = "".join("\t".join(row) + "\n" for row in rows)
    (env.raw / f"{name}-frames.txt").write_text(f"$ {command}\n{frames}")

    def first(after: int, test: Callable[[list[str]], bool]) -> int | None:
        return next((i for i in range(after, len(rows)) if test(rows[i])), None)

    def data_from(address: str) -> Callable[[list[str]], bool]:
        return lambda row: row[2] == address and int(row[4] or 0) > 0

    syn = first(0, lambda row: int(row[3], 16) & 0x12 == 0x02)  # SYN without ACK
    hello = first(0, lambda row: "2" in row[5].split(","))
    flight = None if hello is None else first(hello + 1, data_from(CLIENT_WAN))
    welcome = None if flight is None else first(flight + 1, data_from(SERVER_WAN))
    if syn is None or hello is None or flight is None or welcome is None:
        found = f"SYN {syn}, ServerHello {hello}, the client's answer {flight}, WELCOME {welcome}"
        return {}, f"not all packets found in {name}: {found}"
    at = {
        key: float(rows[i][1])
        for key, i in (("syn", syn), ("hello", hello), ("flight", flight), ("welcome", welcome))
    }
    times = {
        "launch_to_syn": at["syn"] - launched,
        "serverhello": at["hello"] - at["syn"],
        "client_flight": at["flight"] - at["syn"],
        "welcome": at["welcome"] - at["syn"],
        "welcome_to_connected": connected - at["welcome"],
    }
    size = int(rows[welcome][4])
    if size != WELCOME_RECORD:
        return (
            times,
            f"the server's record after the client's answer has {size} bytes, not {WELCOME_RECORD}",
        )
    return times, ""


def series_throughput(env: Env) -> None:
    burner = None
    if env.broken == "busy-vm":
        # R6 has to fail: one CPU of the VM is busy, and the run does not wait for it to calm down.
        burner = subprocess.Popen([sys.executable, "-c", "while True: pass"])
        env.quiet_limit = 2.0
    try:
        for index in range(1, env.plan.runs + 1):
            for direction in ("fwd", "rev"):
                for path in ("baseline", "tunnel"):
                    measure(env, "throughput", path, direction, index)
    finally:
        if burner:
            burner.terminate()  # the program that this run started
            burner.wait(timeout=10)
            env.quiet_limit = 60.0


def series_latency(env: Env) -> None:
    for index in range(1, env.plan.runs + 1):
        for path in ("baseline", "tunnel"):
            measure_ping(env, path, index)
    for index in range(1, env.plan.runs + 1):
        for path in ("baseline", "tunnel"):
            measure(env, "loaded", path, "fwd", index, ping_count=env.plan.load_pings)


def set_netem(env: Env, loss: float) -> None:
    """DELAY_MS and `loss` percent on the router's egress towards the client (c0) and towards the
    server (s0): a packet crosses one of the two, so each direction gets the delay and the loss
    once, and a round trip is twice the delay."""
    for device in ("c0", "s0"):
        lossy = ["loss", f"{loss:g}%"] if loss and env.broken != "loss-not-applied" else []
        if env.broken == "loss-one-side" and device == "s0":
            lossy = []
        command = ["tc", "qdisc", "replace", "dev", device, "root", "netem"]
        env.lab.run("wan", *command, "delay", f"{DELAY_MS}ms", *lossy, "limit", str(NETEM_LIMIT))
    env.netem = True


def segmentation(env: Env, on: bool, name: str) -> None:
    """With the offloading of the veth devices on, TCP builds packets of up to 64 KB and the router
    sees (and netem drops) them as one packet. One drop then loses dozens of segments, and the
    loss per MTU-sized packet is far below the setting. gso_max_segs 1 on the two ends of the WAN
    makes every packet one segment, which is what the wire would carry."""
    text = ""
    for node in ("client", "server"):
        env.lab.run(
            node, "ip", "link", "set", "dev", "eth0", "gso_max_segs", "65535" if on else "1"
        )
        text += f"$ ip -d link show dev eth0   (in {node})\n"
        text += env.lab.run(node, "ip", "-d", "link", "show", "dev", "eth0").stdout
    (env.raw / f"{name}.txt").write_text(text)


def series_loss(env: Env) -> None:
    """The same iperf3 run on both paths at four loss rates. The client starts anew before every
    tunnel run, so that none of them inherits the window of the connection of the one before."""
    stop_client(env)
    segmentation(env, on=False, name="offload-off")
    for loss in LOSS:
        set_netem(env, loss)
        for index in range(1, env.plan.runs + 1):
            start_client(env)  # also under the loss of this point
            measure(env, "loss", "tunnel", "fwd", index, loss)
            measure(env, "loss", "baseline", "fwd", index, loss)
            stop_client(env)
    # G1: the baseline at 1 % again with the offloading on, to see what netem does then.
    segmentation(env, on=True, name="offload-on")
    set_netem(env, 1.0)
    start_client(env)
    for index in range(1, env.plan.runs + 1):
        measure(env, "loss-gso-on", "baseline", "fwd", index, 1.0)
    stop_client(env)


# ---- the checks over all runs --------------------------------------------------------------------


def span(values: list[float], digits: int = 2) -> str:
    return f"{min(values):.{digits}f} to {max(values):.{digits}f}" if values else "-"


def verdicts(env: Env) -> None:
    report = env.report
    everything: list[Run | PingRun | SetupRun] = [*env.iperf, *env.pings, *env.setups]

    def result(ident: str, text: str) -> None:
        """PASS if the check ran at least once and no run reports a problem. "#n" in the text is
        the number of runs that it judged."""
        applying = [item for item in everything if ident in item.checks]
        bad = [f"{item.name}: {item.checks[ident]}" for item in applying if item.checks[ident]]
        if not applying:
            report.verdict(ident, False, "the check never ran, so it proves nothing")
        elif bad:
            shown = " | ".join(bad[:4]) + (" | ..." if len(bad) > 4 else "")
            report.verdict(ident, False, f"{len(bad)} of {len(applying)} failed: {shown}")
        else:
            report.verdict(ident, True, text.replace("#n", str(len(applying))))

    tunnel = [r for r in env.iperf if r.path == "tunnel" and not r.error and r.payload]
    data_side = {"fwd": ("tx_bytes", "acked"), "rev": ("rx_bytes", "received")}
    through = [r.tun[data_side[r.direction][0]] / r.payload for r in tunnel if r.tun]
    carried = [r.outer[data_side[r.direction][1]] / r.payload for r in tunnel if r.outer]
    result(
        "R1",
        f"every tunnel run went through the tunnel (#n runs and pings): tun0 counted "
        f"{span(through)} times the iperf3 payload and the TCP connection to port {PORT} "
        f"{span(carried)} times it (never less; the rest is headers and TLS)",
    )
    baseline = [r for r in env.iperf if r.path == "baseline" and not r.error]
    moved = max((sum(r.tun.values()) for r in baseline), default=0)
    kept = max((r.outer.get("acked", 0) + r.outer.get("received", 0) for r in baseline), default=0)
    result(
        "R2",
        f"every baseline run stayed out of the tunnel (#n runs and pings): the counters of tun0 "
        f"grew by at most {moved} packets and bytes, the connection to port {PORT} carried at "
        f"most {kept} bytes (keepalives), and eth0 carried the payload",
    )
    lossy = [r for r in env.iperf if r.series == "loss" and not r.error and r.netem]

    def shares(loss: float, device: str) -> list[float]:
        return [
            100
            * r.netem[f"{device}_drops"]
            / max(1, r.netem[f"{device}_packets"] + r.netem[f"{device}_drops"])
            for r in lossy
            if r.loss == loss
        ]

    said = "; ".join(
        f"{loss:g} %: {span(shares(loss, 'c0'))} on c0 and {span(shares(loss, 's0'))} on s0"
        for loss in LOSS
        if shares(loss, "c0")
    )
    result(
        "R3",
        f"the loss took effect (#n runs): the share of the packets that each netem qdisc dropped, "
        f"in percent, towards the client (c0) and towards the server (s0), at the settings {said}; "
        f"the qdiscs passed the payload (accepted: within {LOSS_BAND:.0%} of the setting, or 4 "
        "standard deviations of the count)",
    )
    result(
        "R4",
        "no run failed silently: all #n iperf3 runs and pings gave a result (the idle ping was "
        "answered in full; the loaded ping got at least one answer, its lost share is a result)",
    )
    cpu = {
        path: [
            100 * ticks / TICKS / r.wall
            for r in env.iperf
            if r.series == "throughput" and r.path == path and not r.error
            for ticks in (r.ticks_client, r.ticks_server)
        ]
        for path in PATHS
    }
    result(
        "R5",
        f"the CPU time belongs to the programs (#n runs): {span(cpu['tunnel'], 0)} % of a core in "
        f"the tunnel runs, {span(cpu['baseline'], 1)} % in the baseline runs",
    )
    quiet = [item.quiet for item in everything if isinstance(item, Run | PingRun)]
    result("R6", f"the VM was quiet before every run (#n runs, at most {max(quiet):.1%} busy)")
    captured = sum(1 for item in env.setups if item.wire)
    result(
        "S1",
        f"every client start reached 'connected' (#n starts) and the capture shows the handshake "
        f"of each of the {captured} starts that had one",
    )

    control = [dropped_share(r.netem) for r in env.iperf if r.series == "loss-gso-on" and r.netem]
    if control:
        report.say(
            f"NOTE  G1  control, baseline at a setting of 1 % with the offloading of the devices "
            f"left on ({len(control)} runs): netem dropped {span(control)} % of the packets. "
            "A packet of up to 64 KB counts as one there. The loss series runs with "
            "gso_max_segs 1 on both ends of the WAN, so that every packet is one segment"
        )
    report.say()


# ---- the run -------------------------------------------------------------------------------------


def git(*args: str) -> str:
    done = subprocess.run(["git", "-C", str(ROOT), *args], capture_output=True, text=True)
    return done.stdout


def first_line(*command: str) -> str:
    done = subprocess.run(command, capture_output=True, text=True, timeout=10)
    return (done.stdout or done.stderr).splitlines()[0].strip().rstrip(".")


def proc_field(path: str, key: str) -> str:
    """The value of `key: value` in a file of /proc."""
    for line in Path(path).read_text().splitlines():
        if line.startswith(key):
            return line.split(":", 1)[1].strip()
    return "?"


def header(
    report: Report, plan: Plan, quick: bool, broken: str | None, script: Path | None = None
) -> dict[str, str]:
    """What the run was made on. Printed, and kept in runs.json for the tables. `script` is the
    file that makes the run (this one unless another script uses these functions)."""
    paths = ["src", "deploy", "lab", "scripts", "config", "tests/integration", "pyproject.toml"]
    changed = [line[3:] for line in git("status", "--porcelain", "--", *paths).splitlines()]
    tree = "UNCOMMITTED changes in " + ", ".join(changed) if changed else "tree clean"
    this = (script or Path(__file__)).resolve().relative_to(ROOT)
    script_state = (
        f"{this.name} is not committed"
        if git("status", "--porcelain", "--", str(this))
        else f"{this.name} is committed"
    )
    mode = "Full run."
    if quick:
        mode = "QUICK MODE, NOT EVIDENCE."
    if broken:
        mode = f"DAMAGED ON PURPOSE (--break {broken}): {BREAKS[broken]}. NOT EVIDENCE."
    versions = [
        f"kernel {platform.release()}",
        f"Python {platform.python_version()}",
        ssl.OPENSSL_VERSION,
        first_line("iperf3", "--version"),
        first_line("ping", "-V"),
        first_line("tshark", "--version"),
        first_line("tcpdump", "--version"),
    ]
    congestion = Path("/proc/sys/net/ipv4/tcp_congestion_control").read_text().strip()
    load = Path("/proc/loadavg").read_text().split()[0]
    meta = {
        "date": datetime.now().astimezone().isoformat(timespec="seconds"),
        "commit": git("rev-parse", "--short", "HEAD").strip(),
        "tree": f"{tree}; {script_state}",
        "mode": mode,
        "tools": "; ".join(versions),
        "host": (
            f"{os.cpu_count()} CPUs ({proc_field('/proc/cpuinfo', 'model name')}), "
            f"{proc_field('/proc/meminfo', 'MemTotal')} memory, load average {load} at the start, "
            f"tcp_congestion_control {congestion}"
        ),
        "plan": (
            f"{plan.runs} runs per point, iperf3 {plan.seconds} s, {plan.pings} pings, "
            f"{plan.load_pings} pings under load, {plan.setup_runs} client starts per kind, "
            f"loss runs of {plan.loss_seconds} s"
        ),
        "seconds": str(plan.seconds),
        "loss_seconds": str(plan.loss_seconds),
        "pings": str(plan.pings),
        "ticks_per_second": str(TICKS),
    }
    report.say("T20 performance. " + LABEL)
    for key in ("date", "commit", "tools", "host", "plan", "mode"):
        report.say(
            f"{key:<7} {meta[key]}"
            if key != "commit"
            else f"commit  {meta['commit']}, {meta['tree']}"
        )
    report.say()
    return meta


def real_system() -> dict[str, str]:
    """What the lab must never change: links, IPv4 routes, forwarding and the TCP metrics switch
    of the VM itself."""

    def out(*command: str) -> str:
        return subprocess.run(command, capture_output=True, text=True, timeout=10).stdout

    return {
        "ip -br link": out("ip", "-br", "link"),
        "ip route": out("ip", "route"),
        "ip_forward": Path("/proc/sys/net/ipv4/ip_forward").read_text(),
        "tcp_no_metrics_save": Path("/proc/sys/net/ipv4/tcp_no_metrics_save").read_text(),
    }


def make_pki(private: Path) -> Pki:
    """A throwaway PKI made by the project's script. The root passphrase is random, never shown."""
    passphrase = private / "root-ca.pass"
    passphrase.write_text(secrets.token_urlsafe(24) + "\n")
    passphrase.chmod(0o600)
    # Trust files that the group can write are refused (F13), and the umask of this VM is 0002.
    old = os.umask(0o022)
    try:
        command = [str(ROOT / "scripts" / "pki" / "create.sh"), str(private / "pki")]
        command += ["--root-pass-file", str(passphrase)]
        done = subprocess.run(
            command, capture_output=True, text=True, timeout=120, stdin=subprocess.DEVNULL
        )
    finally:
        os.umask(old)
    if done.returncode != 0:
        raise RuntimeError(f"create.sh failed ({done.returncode}): {done.stderr}")
    return Pki(private / "pki", passphrase)


def take_lock() -> int:
    """The lock that the integration tests take too: names and addresses of the lab are global."""
    fd = os.open(LOCK_FILE, os.O_RDONLY | os.O_CREAT, 0o644)
    deadline = time.monotonic() + LOCK_WAIT
    while True:
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            return fd
        except BlockingIOError:
            if time.monotonic() > deadline:
                os.close(fd)
                raise RuntimeError(
                    f"another run has held {LOCK_FILE} for {LOCK_WAIT:g} s"
                ) from None
            time.sleep(0.5)


def interrupt(signum: int, frame: FrameType | None) -> None:
    """The first signal ends the run through its `finally`. From then on all three are ignored: a
    second one (a user who presses Ctrl+C twice, `timeout` after `kill`) must not stop the cleanup
    half way and leave the lab, the PKI and the capture files behind."""
    for number in SIGNALS:
        signal.signal(number, signal.SIG_IGN)
    raise KeyboardInterrupt


def main() -> int:
    parser = argparse.ArgumentParser(
        description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter
    )
    parser.add_argument(
        "--label",
        default=datetime.now().strftime("%Y%m%d-%H%M%S"),
        help="the run is kept in runs/LABEL (default: the time)",
    )
    parser.add_argument("--out", type=Path, help="keep the run here instead of runs/LABEL")
    parser.add_argument(
        "--quick", action="store_true", help="one short run; the numbers are no evidence"
    )
    parser.add_argument(
        "--break",
        dest="broken",
        choices=sorted(BREAKS),
        metavar="NAME",
        help="damage the setup on purpose, one of: " + "; ".join(BREAKS),
    )
    parser.add_argument(
        "--summarize",
        type=Path,
        metavar="DIR",
        help="print the tables of a finished run (its runs.json)",
    )
    args = parser.parse_args()
    if args.summarize:
        print(summary_text(json.loads((args.summarize / "runs.json").read_text())))
        return 0

    plan = QUICK if args.quick else FULL
    out = (args.out or HERE / "runs" / args.label).resolve()
    if out.exists() and any(out.iterdir()):
        print(f"{out} exists and is not empty; choose another --label", file=sys.stderr)
        return 2
    for sub in ("raw", "captures", "lab"):
        (out / sub).mkdir(parents=True, exist_ok=True)
    report = Report(out)
    for number in SIGNALS:  # before anything that has to be cleaned up exists
        signal.signal(number, interrupt)
    private = Path(tempfile.mkdtemp(prefix="t20-"))  # mode 0700
    (private / "lab").mkdir()
    lock = -1
    env: Env | None = None
    broke = False
    meta: dict[str, str] = {}
    before = real_system()
    locked = False
    started = time.monotonic()
    try:
        lock = take_lock()
        locked = True  # from here on the lab is ours, and only then may this run remove it
        meta = header(report, plan, args.quick, args.broken)
        stale = sorted(set(Path(tempfile.gettempdir()).glob("t20-*")) - {private})
        if stale:
            report.say(f"WARNING  left by a killed run, delete them (they hold a PKI): {stale}")
        remove_lab()  # a cold start: whatever an earlier run left is gone
        pki = make_pki(private)
        env = Env(
            Lab(private / "lab", pki),
            report,
            plan,
            out / "raw",
            out / "captures",
            args.broken,
            (out / "raw" / "commands.txt").open("w"),
        )
        for command in ("up", "check"):
            done = subprocess.run(
                sudo_lab(command),
                capture_output=True,
                text=True,
                timeout=60,
                stdin=subprocess.DEVNULL,
            )
            if done.returncode != 0:
                raise RuntimeError(f"lab {command} failed ({done.returncode}): {done.stderr}")
        report.verdict("L1", True, f"cold start; netns-lab.sh check says '{done.stdout.strip()}'")
        env.server = env.lab.server()
        env.lab.gateway()  # forwarding and the firewall: the server is the gateway of the LAN
        no_metrics(env)
        report.say()
        report.say("Without the tunnel")
        control_without_tunnel(env)
        report.say()
        report.say(
            f"Reference: openssl speed, the cipher of the tunnel, {plan.cipher_seconds} s a block"
        )
        reference_cipher(env)
        report.say()
        report.say(
            f"Set-up time of the client ({plan.setup_runs} starts without and with a capture)"
        )
        series_setup(env)
        report.say()
        report.say(f"Throughput, {plan.runs} runs of {plan.seconds} s per point")
        start_client(env)
        series_throughput(env)
        report.say()
        report.say(f"Latency, {plan.runs} runs of ping -c {plan.pings} -i 0.2, then next to iperf3")
        series_latency(env)
        report.say()
        report.say(
            f"Packet loss, {DELAY_MS} ms delay in each direction, {plan.runs} runs per point"
        )
        series_loss(env)
        report.say()
    except (Exception, pytest.fail.Exception, KeyboardInterrupt) as exc:
        broke = True
        report.say(f"ERROR  the run broke, what follows is not proven: {type(exc).__name__}: {exc}")
    finally:
        # Without the lock the lab belongs to another run, and removing it would destroy that run.
        try:
            if env:
                env.commands.close()
                env.lab.teardown()
                # The logs of the busvpn programs go with the evidence; all of them if it broke.
                for program in env.lab.programs:
                    if broke or program.name.startswith("busvpn"):
                        shutil.copy(program.log_path, out / "lab" / program.log_path.name)
            if locked:
                remove_lab()
        except (Exception, pytest.fail.Exception) as exc:
            broke = True
            report.say(f"ERROR  the lab could not be removed: {exc}")
        shutil.rmtree(private, ignore_errors=True)
        if lock >= 0:
            os.close(lock)

    if env:
        data = {
            "meta": meta,
            "iperf": [asdict(r) for r in env.iperf],
            "ping": [asdict(p) for p in env.pings],
            "setup": [asdict(s) for s in env.setups],
            "reference": env.reference,
        }
        (out / "runs.json").write_text(json.dumps(data, indent=1) + "\n")
        if not broke:
            try:
                verdicts(env)
                (out / "summary.md").write_text(summary_text(data))
            except Exception as exc:  # a bug here must not hide the checks of the cleanup
                broke = True
                report.say(f"ERROR  the evaluation broke: {type(exc).__name__}: {exc}")

    left = [private.name] * private.exists()
    report.verdict(
        "C1",
        not left,
        "the throwaway PKI is deleted" if not left else f"LEFT BEHIND: {left}",
    )
    netns = subprocess.run(["ip", "netns", "list"], capture_output=True, text=True).stdout.strip()
    if locked:
        report.verdict(
            "C2",
            not netns,
            "no namespace left (ip netns list is empty)"
            if not netns
            else f"namespaces left: {netns}",
        )
    else:
        report.say("NOTE  C2  not checked: this run never held the lock and did not touch the lab")
    after = real_system()
    changed = [key for key in before if before[key] != after[key]]
    report.verdict(
        "C3",
        not changed,
        "the real system is unchanged (ip -br link, ip route, ip_forward, tcp_no_metrics_save)"
        if not changed
        else f"the real system changed: {changed}",
    )

    bad = [ident for ident, ok in report.results if not ok]
    seconds = time.monotonic() - started
    report.say()
    tag = " (not evidence)" if args.quick or args.broken else ""
    if broke:
        report.say(
            f"RESULT: ERROR after {seconds:.0f} s: the run broke ({len(bad)} checks failed){tag}"
        )
    elif bad:
        report.say(
            f"RESULT: FAIL, {len(bad)} of {len(report.results)} checks failed: "
            f"{', '.join(bad)} ({seconds:.0f} s){tag}"
        )
    else:
        n = len(report.results)
        report.say(f"RESULT: PASS, {n} of {n} checks ({seconds:.0f} s){tag}")
    report.say(f"kept in {out}")
    report.close()
    return 2 if broke else 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
