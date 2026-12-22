#!/usr/bin/env python3
"""T23, client side: the T19 checks and the T20 figures between two machines (R10, R11, D24).

Run on the client VM, as root, with the Python of the system (no repository is needed):

    sudo python3 -B client.py

One run, about 11 minutes, no questions. It needs `curl`, `tcpdump`, `tshark`, `iperf3`, `ping`,
`ip` and `ss`, and the client that install-client.sh put into /opt/busvpn. The server VM has to run
`server.py` of this directory first (it starts the VPN server, the LAN host and two iperf3
servers). All checks are made here, with this VM's own tshark; the run ends with one tar that holds
text results and the pcaps of the interface towards the server, and prints the `scp` command.

What it does, in this order (the IDs are those of T19 and T20, `README.md` explains each):

  P1      refuses to run on the server VM, with another client running, or without the client
  C0      before the start: curl to the private LAN host times out, the route does not use tun0
  A       the client with the debug key log (D18), captures from before the start. V1.x: only the
          two hellos are readable, TLS 1.3, group, cipher, SNI. V2.x: a marker ping to the LAN
          host is on tun0 and not on the wire, and after the client has ended it leaves in
          plaintext (the positive control). V3.x: with the key log the certificates show up.
          The key log is deleted right after V3 (K1)
  S1      10 client starts, time from the start to "connected"
  B       the client without key log, no capture: iperf3 both ways and ping, idle and loaded,
          through the tunnel to the LAN host and, as the baseline, to the server's own address
          (R1, R2, R4, R5, R6)
  E, F    the client is ended with SIGINT; nothing is left behind, the real system is unchanged

Everything goes into a private temporary directory (mode 0700) that is deleted at the end, also
after Ctrl+C or a second signal. The key log lives in its own subdirectory that is never put into
the tar, and the tar is searched for key material before it is announced. Nothing on this VM is
changed for good: no NetworkManager, firewall, sysctl, route or file outside the temporary
directory and the tar. Exit code 0: every check passed. 1: a check failed. 2: the run broke or was
refused, so nothing was proven.

Options (`--help`) name the server address, the interfaces and the files. The defaults are those of
the real VMs; the rehearsal in the namespace lab sets them (see rehearse.py). `--break NAME`
damages the run on purpose, to show that a check can fail; `--quick` is a short run whose numbers
are no evidence.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import math
import os
import platform
import re
import shlex
import shutil
import signal
import socket
import ssl
import statistics
import subprocess
import sys
import tarfile
import tempfile
import time
import tomllib
import zlib
from dataclasses import asdict, dataclass, field
from datetime import datetime
from pathlib import Path
from types import FrameType
from typing import Any

sys.dont_write_bytecode = True

LABEL = (
    "two VirtualBox VMs on one laptop, host-only network 192.168.56.0/24: not a physical network "
    "and not the namespace lab. Both VMs share the laptop's CPUs."
)
PORT = 8443
MARKER = "BUSVPN-MARKER-01"  # 16 bytes, the most that `ping -p` takes; the same as in T19
MARKER_FILTER = f'frame contains "{MARKER}"'
PINGS = 10  # marker pings
# One echo packet is 84 bytes, the frame header 3, and TLS adds 22 (header, content type, tag).
BYTES_PER_PING = 84 + 3
PRIVATE = "(ip.addr==10.10.10.0/24 || ip.addr==10.10.20.0/24)"
PRIVATE_BPF = "net 10.10.0.0/16"  # the capture on the interface that a leak would use
TICKS = os.sysconf("SC_CLK_TCK")
QUIET = 0.05  # the VM may be this busy (of all CPUs) when a run starts
TUNNEL_GONE = r"The VPN has stopped: traffic for \S+, \S+ is not protected now"
SYSTEMD_DIRS = (
    "/etc/systemd/system:/run/systemd/system:/usr/lib/systemd/system:/lib/systemd/system:"
    "/usr/local/lib/systemd/system"
)
SIGNALS = (signal.SIGINT, signal.SIGTERM, signal.SIGHUP)
GROUPS = {4588: "X25519MLKEM768", 29: "x25519"}
SUITES = {"0x1301", "0x1302", "0x1303"}
HANDSHAKE = {
    1: "ClientHello",
    2: "ServerHello",
    8: "EncryptedExtensions",
    11: "Certificate",
    13: "CertificateRequest",
    15: "CertificateVerify",
    20: "Finished",
    25: "CompressedCertificate",
}
# What a VM announces on a link by itself. Not the VPN's traffic: listed, never hidden.
BACKGROUND = {
    ("udp", "5353", "224.0.0.251"): "mDNS",
    ("udp", "5353", "ff02::fb"): "mDNS",
    ("udp", "5355", "224.0.0.252"): "LLMNR",
    ("udp", "5355", "ff02::1:3"): "LLMNR",
    ("udp", "1900", "239.255.255.250"): "SSDP",
    ("igmp", "", ""): "IGMP",
}

BREAKS = {
    "ping-around-tunnel": "the marker ping is bound to the WAN interface (V2.1, V2.2)",
    "ping-via-default-route": "the marker ping is bound to the interface of the default route",
    "control-in-tunnel": "the control ping is sent while the tunnel is still up (V2.3)",
    "no-key-log": "the client runs without --keylog (V3.1 to V3.4)",
    "keep-keylog": "the key log is not deleted when it should be (K1)",
    "tunnel-bypass": "the 'tunnel' runs go to the server's own address, not through tun0 (R1)",
    "baseline-through-tunnel": "the 'baseline' runs go to the LAN host, through tun0 (R2)",
    "busy-vm": "a program burns one CPU of this VM during the throughput series (R6)",
}


class Refused(Exception):
    """A precondition is not met. Nothing was started, nothing is left behind."""


class Interrupted(BaseException):
    """The first SIGINT, SIGTERM or SIGHUP: end through `finally`, and ignore every later one."""


# ---- plans and results ---------------------------------------------------------------------------


@dataclass(frozen=True)
class Plan:
    runs: int  # repetitions of every point
    seconds: int  # length of an iperf3 run
    pings: int  # echo requests of a latency run
    load_pings: int  # echo requests while iperf3 runs
    setup_runs: int  # client starts

    @property
    def load_seconds(self) -> int:
        """iperf3 runs longer than the ping: the ping starts when the load is at speed."""
        return math.ceil(self.load_pings * 0.2) + 4


FULL = Plan(runs=5, seconds=10, pings=100, load_pings=40, setup_runs=10)
QUICK = Plan(runs=1, seconds=3, pings=10, load_pings=10, setup_runs=2)


@dataclass
class Run:
    """One iperf3 run (or a probe) with the counters around it."""

    series: str  # probe, throughput, loaded
    path: str  # tunnel, baseline
    direction: str  # fwd: the client sends; rev: iperf3 -R
    index: int
    target: str = ""
    command: str = ""
    raw: str = ""
    error: str = ""
    attempts: int = 1
    start_epoch: float = 0.0
    end_epoch: float = 0.0
    mbit: float = 0.0  # what arrived, according to iperf3
    payload: int = 0
    retransmits: int = -1
    wall: float = 0.0  # seconds between the two readings of the CPU
    ticks_client: int = 0
    vm_ticks: int = 0
    quiet: float = 0.0
    tun: dict[str, int] = field(default_factory=dict)  # growth of the counters of tun0
    wan: dict[str, int] = field(default_factory=dict)  # of the interface towards the server
    outer: dict[str, int] = field(default_factory=dict)  # of the TCP connection to port 8443
    checks: dict[str, str] = field(default_factory=dict)  # id -> "" (passed) or what is wrong

    @property
    def name(self) -> str:
        return f"{self.series} {self.path} {self.direction} #{self.index}"


@dataclass
class PingRun:
    series: str  # idle, loaded
    path: str
    index: int
    target: str = ""
    command: str = ""
    raw: str = ""
    start_epoch: float = 0.0
    end_epoch: float = 0.0
    sent: int = 0
    received: int = 0
    rtts: list[float] = field(default_factory=list)
    summary: dict[str, float] = field(default_factory=dict)
    tun: dict[str, int] = field(default_factory=dict)
    wan: dict[str, int] = field(default_factory=dict)
    quiet: float = 0.0
    checks: dict[str, str] = field(default_factory=dict)

    @property
    def name(self) -> str:
        return f"ping {self.series} {self.path} #{self.index}"


@dataclass
class Start:
    """One start of the client: from the command to the log line 'connected to'."""

    kind: str  # a (the key log session), setup, b (the series)
    index: int
    start_epoch: float = 0.0
    connected_epoch: float = 0.0
    end_epoch: float = 0.0
    exit_code: int | None = None
    log: str = ""  # the file in raw/
    last_line: str = ""
    summary: str = ""  # the 'session ended: ...' text of the client

    @property
    def millis(self) -> float:
        return 1000 * (self.connected_epoch - self.start_epoch)


# ---- the report ----------------------------------------------------------------------------------


class Report:
    def __init__(self, out: Path) -> None:
        self.results: list[tuple[str, bool]] = []
        self.hows: dict[str, str] = {}
        self._file = (out / "verdicts.txt").open("w")

    def say(self, text: str = "") -> None:
        print(text, flush=True)
        self._file.write(text + "\n")
        self._file.flush()

    def progress(self, text: str) -> None:
        self.say(f"{datetime.now():%H:%M:%S}  {text}")

    def verdict(self, ident: str, ok: bool, text: str, *how: str) -> None:
        self.results.append((ident, ok))
        self.say(f"{'PASS' if ok else 'FAIL'}  {ident:<5} {text}")
        for name in how:
            if name in self.hows:
                self.say(f"            {self.hows[name]}")

    def close(self) -> None:
        self._file.close()


# ---- children ------------------------------------------------------------------------------------


class Proc:
    """A program that this script started: own session (a Ctrl+C in the terminal reaches only this
    script, which then ends the children in order), output in a file, ended in `finally`."""

    def __init__(
        self,
        env: Env,
        name: str,
        argv: list[str],
        log: Path,
        *,
        stdout: Path | None = None,
        extra_env: dict[str, str] | None = None,
    ) -> None:
        self.name = name
        self.argv = argv
        self.log_path = log
        log_file = log.open("wb")
        out_file = stdout.open("wb") if stdout else log_file
        try:
            self._proc = subprocess.Popen(
                argv,
                stdin=subprocess.DEVNULL,
                stdout=out_file,
                stderr=log_file,
                start_new_session=True,
                env={**os.environ, **(extra_env or {})},
            )
        finally:
            log_file.close()
            if stdout:
                out_file.close()
        env.children.append(self)

    @property
    def pid(self) -> int:
        return self._proc.pid

    @property
    def alive(self) -> bool:
        return self._proc.poll() is None

    @property
    def returncode(self) -> int | None:
        return self._proc.poll()

    @property
    def log(self) -> str:
        return self.log_path.read_text(errors="replace")

    def failure(self, headline: str) -> str:
        tail = "\n".join(self.log.splitlines()[-15:])
        return f"{headline}\n--- output of {self.name} ({self.argv[0]}) ---\n{tail}"

    def wait_for(self, pattern: str, timeout: float) -> re.Match[str]:
        """Wait until the output matches. The program ending first, or the time running out, is an
        error with the program's own words."""
        deadline = time.monotonic() + timeout
        while True:
            found = re.search(pattern, self.log, re.MULTILINE)
            if found:
                return found
            if not self.alive:
                raise RuntimeError(self.failure(f"{self.name} ended ({self.returncode}) early"))
            if time.monotonic() >= deadline:
                raise RuntimeError(self.failure(f"{self.name}: no {pattern!r} after {timeout:g} s"))
            time.sleep(0.01)  # until the condition above holds

    def wait(self, timeout: float) -> int:
        try:
            return self._proc.wait(timeout)
        except subprocess.TimeoutExpired:
            self._proc.kill()
            self._proc.wait()
            raise RuntimeError(
                self.failure(f"{self.name} did not end within {timeout:g} s")
            ) from None

    def stop(self, sig: signal.Signals = signal.SIGINT, timeout: float = 15.0) -> int:
        if self.alive:
            try:
                os.kill(self.pid, sig)
            except ProcessLookupError:
                pass  # ended between the check and the signal
        return self.wait(timeout)

    def kill(self) -> None:
        """For the cleanup: whatever is left of this child goes."""
        if self.alive:
            self._proc.send_signal(signal.SIGKILL)
        self._proc.wait()


@dataclass
class CaptureStats:
    captured: int
    received: int
    dropped: int


class Capture:
    """tcpdump on one interface, written through its standard output into a file of ours: tcpdump
    drops its rights after it has opened the interface and could then not open the file."""

    def __init__(self, env: Env, name: str, interface: str, bpf: str = "") -> None:
        self.name = name
        self.interface = interface
        self.path = env.pcaps / f"{name}.pcap"
        command = ["tcpdump", "-i", interface, "-n", "-s", "0", "-U", "--immediate-mode", "-w", "-"]
        if bpf:
            command.append(bpf)
        self.bpf = bpf
        self.proc = Proc(
            env, f"tcpdump {name}", command, env.raw / f"{name}.tcpdump.txt", stdout=self.path
        )
        self.proc.wait_for(r"listening on ", 10)
        self.stats: CaptureStats | None = None
        env.captures.append(self)

    def stop(self) -> CaptureStats:
        if self.stats is None:
            self.proc.stop(signal.SIGINT)
            counts = {}
            for what in ("captured", "received by filter", "dropped by kernel"):
                found = re.search(rf"(\d+) packets {what}", self.proc.log)
                if not found:
                    raise RuntimeError(
                        self.proc.failure(f"tcpdump {self.name} printed no statistics")
                    )
                counts[what] = int(found[1])
            self.stats = CaptureStats(*counts.values())
        return self.stats


# ---- the environment of the run ------------------------------------------------------------------


@dataclass
class Env:
    o: argparse.Namespace
    plan: Plan
    report: Report
    tmp: Path  # mode 0700; deleted at the end
    out: Path  # what goes into the tar
    raw: Path
    pcaps: Path
    secret: Path  # mode 0700; the key log is here and is never put into the tar
    facts: dict[str, Any] = field(default_factory=dict)
    children: list[Proc] = field(default_factory=list)
    captures: list[Capture] = field(default_factory=list)
    starts: list[Start] = field(default_factory=list)
    iperf: list[Run] = field(default_factory=list)
    pings: list[PingRun] = field(default_factory=list)
    keylog: Path | None = None
    keylog_lines: int = 0
    commands: list[str] = field(default_factory=list)
    client: VpnClient | None = None  # the client of the series, for the CPU readings
    quiet_limit: float = 5.0
    _shark: Shark | None = None

    @property
    def shark(self) -> Shark:
        if self._shark is None:
            self._shark = Shark(self)
        return self._shark

    def say(self, text: str) -> None:
        self.report.progress(text)

    def remember(self, raw: str, argv: list[str]) -> None:
        self.commands.append(f"{raw}\t{shlex.join(argv)}")

    def run(
        self, argv: list[str], timeout: float = 30.0, raw: str | None = None
    ) -> subprocess.CompletedProcess[str]:
        """A short command, finished before it returns. Its output is kept in raw/ if `raw` names
        the file."""
        done = subprocess.run(
            argv, capture_output=True, text=True, timeout=timeout, stdin=subprocess.DEVNULL
        )
        if raw:
            (self.raw / raw).write_text(f"$ {shlex.join(argv)}\n{done.stdout}{done.stderr}")
            self.remember(raw, argv)
        return done


def run_quiet(argv: list[str], timeout: float = 10.0) -> str:
    """stdout of a command, or the reason why there is none, as one line."""
    try:
        done = subprocess.run(
            argv, capture_output=True, text=True, timeout=timeout, stdin=subprocess.DEVNULL
        )
    except (OSError, subprocess.TimeoutExpired) as exc:
        return f"({argv[0]}: {exc})"
    return done.stdout if done.returncode == 0 else f"({argv[0]} exit {done.returncode})"


# ---- counters ------------------------------------------------------------------------------------


def link_stats(device: str) -> dict[str, int] | None:
    """The kernel's counters of an interface, or None if it does not exist."""
    base = Path("/sys/class/net") / device / "statistics"
    try:
        return {
            key: int((base / key).read_text())
            for key in ("rx_bytes", "tx_bytes", "rx_packets", "tx_packets", "tx_dropped")
        }
    except FileNotFoundError:
        return None


def proc_ticks(pid: int) -> int:
    """utime + stime of a process, all threads, in clock ticks (man 5 proc: fields 14 and 15)."""
    fields = Path(f"/proc/{pid}/stat").read_text().rsplit(")", 1)[1].split()
    return int(fields[11]) + int(fields[12])


def vm_cpu() -> tuple[int, int]:
    """(busy, all) CPU ticks of all CPUs of this VM, from /proc/stat. Steal counts as busy."""
    user, nice, system, idle, iowait, irq, softirq, steal = map(
        int, Path("/proc/stat").read_text().splitlines()[0].split()[1:9]
    )
    busy = user + nice + system + irq + softirq + steal
    return busy, busy + idle + iowait


def wait_quiet(limit: float) -> float:
    """Wait until this VM has been at most 5 % busy for half a second. Returns how busy it was in
    the last window; a value above QUIET means that it did not calm down within `limit` seconds."""
    deadline = time.monotonic() + limit
    while True:
        first = vm_cpu()
        time.sleep(0.5)  # the length of the window, not a wait for something
        last = vm_cpu()
        busy = (last[0] - first[0]) / max(1, last[1] - first[1])
        if busy <= QUIET or time.monotonic() >= deadline:
            return busy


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

    return {
        "port": int(lines[0].split()[-2].rsplit(":", 1)[1]),  # the client's port: tells a new one
        "acked": number("bytes_acked"),  # bytes of ours that the server has acknowledged
        "received": number("bytes_received"),
    }


@dataclass
class Sample:
    at: float
    ticks: int  # CPU time of the client program, 0 if none runs
    cpu: tuple[int, int]
    tun: dict[str, int] | None
    wan: dict[str, int] | None
    outer: dict[str, int] | None


def take(env: Env, *, procs_first: bool) -> Sample:
    """Read every counter. The CPU times need no extra command, so they are read last before a run
    and first after it: the window of the CPU is then the run and not the calls around it."""
    pid = env.client.proc.pid if env.client else 0

    def procs() -> tuple[float, int, tuple[int, int]]:
        return time.monotonic(), proc_ticks(pid) if pid else 0, vm_cpu()

    if procs_first:
        at, ticks, cpu = procs()
    tun = link_stats(env.o.tun_if)
    wan = link_stats(env.o.wan_if)
    ss = env.run(["ss", "-tinH", "state", "established", f"( dport = :{PORT} )"]).stdout
    outer = parse_outer(ss)
    if not procs_first:
        at, ticks, cpu = procs()
    return Sample(at, ticks, cpu, tun, wan, outer)


def grown(before: dict[str, int] | None, after: dict[str, int] | None) -> dict[str, int]:
    """after - before for every counter. Empty if one is missing, or if it is not the same TCP
    connection (another port): the checks then say that there is nothing to compare."""
    if before is None or after is None or before.get("port") != after.get("port"):
        return {}
    return {key: after[key] - value for key, value in before.items() if key != "port"}


# ---- facts about this machine --------------------------------------------------------------------


def route_device(destination: str) -> str:
    """The interface that the kernel would use for a destination, or why it has none."""
    done = subprocess.run(
        ["ip", "-j", "-4", "route", "get", destination],
        capture_output=True,
        text=True,
        timeout=10,
        stdin=subprocess.DEVNULL,
    )
    if done.returncode != 0:
        return f"(no route: {done.stderr.strip()})"
    return str(json.loads(done.stdout)[0].get("dev", "?"))


def address_of(device: str) -> str:
    text = run_quiet(["ip", "-j", "-4", "addr", "show", "dev", device])
    shown = json.loads(text) if text.startswith("[") else []
    for item in shown:
        for info in item.get("addr_info", []):
            return str(info["local"])
    raise Refused(f"{device} has no IPv4 address")


def processes() -> list[tuple[int, list[str]]]:
    """(pid, argv) of every process, from /proc."""
    found = []
    for entry in Path("/proc").iterdir():
        if entry.name.isdigit():
            try:
                raw = (entry / "cmdline").read_bytes()
            except OSError:
                continue
            found.append((int(entry.name), raw.decode(errors="replace").split("\0")))
    return found


def busvpn_clients() -> list[int]:
    """Processes that look like `busvpn client`: an argument named busvpn, then 'client'."""
    mine = {os.getpid(), os.getppid()}
    found = []
    for pid, argv in processes():
        for number, arg in enumerate(argv):
            if pid not in mine and Path(arg).name == "busvpn" and "client" in argv[number + 1 :]:
                found.append(pid)
                break
    return found


def leftovers(names: tuple[str, ...]) -> set[int]:
    """PIDs of programs that this script starts (by the name of argv[0]); to see what is new."""
    return {
        pid for pid, argv in processes() if any(Path(arg).name in names for arg in argv[:2] if arg)
    }


def ssh_peers() -> list[str]:
    """Addresses of the machines that have an SSH session with this one: their frames on the
    interface towards the server are not the VPN's, and the user may well be one of them."""
    shown = run_quiet(["ss", "-Htn", "state", "established", "( sport = :22 )"])
    peers = []
    for line in shown.splitlines():
        fields = line.split()
        if len(fields) >= 2:  # the last two are the local and the peer address:port
            peers.append(fields[-1].rsplit(":", 1)[0].strip("[]"))
    return sorted(set(peers))


def real_system() -> dict[str, str]:
    """What this run must not change: links, addresses, routes, rules, forwarding, the firewall and
    the connection profiles of NetworkManager (names only: its UUIDs are new at every start)."""

    def out(*command: str) -> str:
        return run_quiet(list(command))

    forward = Path("/proc/sys/net/ipv4/ip_forward").read_text()
    nft = shutil.which("nft") or "/usr/sbin/nft"
    nmcli = (
        out("nmcli", "-t", "-f", "NAME,TYPE,DEVICE", "connection", "show")
        if shutil.which("nmcli")
        else "(no nmcli)"
    )
    return {
        "ip -br link": out("ip", "-br", "link"),
        "ip -4 -br addr": out("ip", "-4", "-br", "addr"),
        "ip route": out("ip", "route"),
        "ip -4 rule": out("ip", "-4", "rule"),
        "ip_forward": forward,
        "nft list ruleset": out(nft, "list", "ruleset"),
        "nmcli connections": "\n".join(sorted(nmcli.splitlines())),
    }


# ---- preflight -----------------------------------------------------------------------------------


def preflight(o: argparse.Namespace) -> dict[str, Any]:
    """The refusals. Reads only; raises Refused with the reason and what to do."""
    if os.geteuid() != 0:
        raise Refused("run it as root: sudo python3 -B client.py")
    for directory in o.unit_dirs.split(":"):
        for unit in ("busvpn-server.service", "busvpn-lan.service"):
            if (Path(directory) / unit).exists():
                raise Refused(
                    f"{Path(directory) / unit} exists: this is the server VM. This script is "
                    "for the client VM (BUS-client) and does nothing here"
                )
    config = Path(o.config)
    if (config.parent / "server.toml").exists():
        raise Refused(f"{config.parent / 'server.toml'} exists: this is the server VM")
    busvpn = Path(o.busvpn)
    if not busvpn.is_file() or not os.access(busvpn, os.X_OK):
        raise Refused(
            f"{busvpn} is missing or not executable: install the client first (klient.md)"
        )
    if not config.is_file():
        raise Refused(f"{config} is missing: install the client first (klient.md)")
    running = busvpn_clients()
    if running:
        raise Refused(f"a busvpn client is already running (pid {running}): end it first (Ctrl+C)")
    missing = [
        tool
        for tool in ("curl", "tcpdump", "tshark", "iperf3", "ping", "ip", "ss")
        if not shutil.which(tool)
    ]
    if missing:
        raise Refused(f"missing programs: {', '.join(missing)} (install-client.sh installs them)")
    if Path("/sys/class/net", o.tun_if).exists():
        raise Refused(f"{o.tun_if} exists already: a tunnel or another program is using it")
    if not Path("/sys/class/net", o.wan_if).exists():
        raise Refused(f"interface {o.wan_if} does not exist (see `ip -br link`)")
    with config.open("rb") as handle:
        settings = tomllib.load(handle)
    if settings.get("server") != o.server:
        raise Refused(f"{config} names the server {settings.get('server')}, not {o.server}")
    if int(settings.get("port", PORT)) != PORT or settings.get("tun", "tun0") != o.tun_if:
        raise Refused(f"{config} has another port or tun device than {PORT} and {o.tun_if}")
    wan_ip = address_of(o.wan_if)
    if route_device(o.server) != o.wan_if:
        raise Refused(f"the route to {o.server} does not use {o.wan_if}: {route_device(o.server)}")
    pinged = subprocess.run(
        ["ping", "-c", "2", "-W", "2", o.server], capture_output=True, text=True, timeout=15
    )
    if pinged.returncode != 0:
        raise Refused(
            f"{o.server} does not answer ping. Is the server VM up and server.py running there?"
        )
    free = shutil.disk_usage(tempfile.gettempdir()).free
    if free < 300_000_000:
        raise Refused(f"only {free // 1_000_000} MB free in {tempfile.gettempdir()}, need 300")
    return {
        "wan_ip": wan_ip,
        "ssh_peers": ssh_peers(),
        "settings": {
            key: settings[key]
            for key in ("server", "port", "server_name", "tun")
            if key in settings
        },
        "cert": settings.get("cert"),
        "ca": settings.get("ca"),
        "route_if_before": route_device(o.lan_host),
    }


# ---- tshark --------------------------------------------------------------------------------------


class Shark:
    """tshark on the finished captures. Every call is kept in raw/<name>.txt with its command."""

    def __init__(self, env: Env) -> None:
        self.env = env

    def run(self, pcap: Path, name: str, args: list[str], shown: str, keylog: Path | None) -> str:
        decode = ["-n", "-d", f"tcp.port=={PORT},tls"]
        command = ["tshark", "-r", str(pcap), *decode]
        listed = ["tshark", "-r", pcap.name, *decode]
        if keylog is not None:
            command += ["-o", f"tls.keylog_file:{keylog}"]
            listed += ["-o", "tls.keylog_file:keys.log"]  # the real path would be of no use
        done = subprocess.run(
            [*command, *args], capture_output=True, text=True, timeout=120, stdin=subprocess.DEVNULL
        )
        if done.returncode != 0:
            raise RuntimeError(f"tshark failed ({done.returncode}) for {name}: {done.stderr}")
        header = f"$ {shlex.join([*listed, *args])}\n"
        (self.env.raw / f"{name}.txt").write_text(header + (done.stdout or "(no output)\n"))
        self.env.report.hows[name] = f"{shown}   [{pcap.name} -> raw/{name}.txt]"
        return done.stdout

    def rows(
        self, pcap: Path, name: str, display_filter: str, *fields: str, keylog: Path | None = None
    ) -> list[list[str]]:
        """One row per frame that matches; several values of one field are joined by commas."""
        args = ["-Y", display_filter, "-T", "fields", "-E", "separator=/t", "-E", "occurrence=a"]
        for one in fields:
            args += ["-e", one]
        shown = f"tshark -Y {shlex.quote(display_filter)} " + " ".join(f"-e {f}" for f in fields)
        return [line.split("\t") for line in self.run(pcap, name, args, shown, keylog).splitlines()]

    def count(self, pcap: Path, name: str, display_filter: str) -> int:
        return len(self.rows(pcap, name, display_filter, "frame.number"))

    def verbose(self, pcap: Path, name: str, display_filter: str) -> str:
        shown = f"tshark -Y {shlex.quote(display_filter)} -V"
        return self.run(pcap, name, ["-Y", display_filter, "-V"], shown, None)


def x509(source: list[str], data: bytes | None = None) -> tuple[str, str, str]:
    """(subject, issuer, sha256 fingerprint) of the first certificate in a file or of a DER blob,
    as the openssl program prints them. Certificates are public data."""
    command = ["openssl", "x509", "-noout", "-subject", "-issuer", "-nameopt", "RFC2253"]
    command += ["-fingerprint", "-sha256", *source]
    done = subprocess.run(command, input=data, capture_output=True, check=True, timeout=10)
    text = done.stdout.decode()
    found = [re.search(rf"^{key}=(.*)$", text, re.MULTILINE) for key in ("subject", "issuer")]
    found.append(re.search(r"Fingerprint=(\S+)", text))
    if not all(found):
        raise RuntimeError(f"openssl x509 printed an unexpected text: {text!r}")
    subject, issuer, fingerprint = (match[1] for match in found if match)
    return subject, issuer, fingerprint


def common_name(name: str) -> str:
    found = re.search(r"CN=([^,]+)", name)
    return found[1] if found else name


def certificate_list(body: bytes) -> list[bytes]:
    """The DER certificates in the body of a TLS 1.3 Certificate message (RFC 8446, 4.4.2)."""
    pos = 1 + body[0]  # certificate_request_context
    end = pos + 3 + int.from_bytes(body[pos : pos + 3])
    pos += 3
    certificates = []
    while pos < end:
        size = int.from_bytes(body[pos : pos + 3])
        certificates.append(body[pos + 3 : pos + 3 + size])
        pos += 3 + size
        pos += 2 + int.from_bytes(body[pos : pos + 2])  # the extensions of this entry
    return certificates


def who(env: Env, address: str) -> str:
    return {env.facts["wan_ip"]: "client", env.o.server: "server"}.get(address, address)


def name_of(kind: int) -> str:
    return f"{HANDSHAKE.get(kind, 'type')}({kind})"


def handshake_messages(rows: list[list[str]]) -> list[tuple[str, int]]:
    return [(src, int(kind)) for src, kinds, *_ in rows for kind in kinds.split(",")]


# ---- ping and curl -------------------------------------------------------------------------------

_PING_COUNTS = re.compile(r"(\d+) packets transmitted, (\d+) received")
_RTT_LINE = re.compile(r"rtt min/avg/max/mdev = ([\d.]+)/([\d.]+)/([\d.]+)/([\d.]+) ms")
_RTT_REPLY = re.compile(r"time=([\d.]+) ms")


def ping_command(
    destination: str, count: int, wait: float, pattern: str | None = None, device: str = ""
) -> list[str]:
    command = ["ping", "-D", "-c", str(count), "-i", "0.2", "-W", f"{wait:g}", "-s", "56"]
    if device:
        command[1:1] = ["-I", device]
    return [*command, *(["-p", pattern] if pattern else []), destination]


def read_ping(text: str) -> tuple[int, int, list[float], dict[str, float]]:
    """(sent, received, round trips in ms, ping's own min, avg, max, mdev)."""
    counts = _PING_COUNTS.search(text)
    if counts is None:
        raise RuntimeError(f"ping printed no statistics:\n{text}")
    found = _RTT_LINE.search(text)
    summary = (
        dict(zip(("min", "avg", "max", "mdev"), map(float, found.groups()), strict=True))
        if found
        else {}
    )
    return int(counts[1]), int(counts[2]), [float(ms) for ms in _RTT_REPLY.findall(text)], summary


def marker_ping(env: Env, name: str, bind_to: str = "") -> tuple[int, int, float]:
    """PINGS echo requests with the marker as payload to the LAN host. Returns (sent, received,
    the time of the start). `bind_to` binds the socket to an interface, so that the packets leave
    through it whatever the routes say (the breakages)."""
    command = ping_command(env.o.lan_host, PINGS, 1.0, MARKER.encode().hex(), bind_to)
    start = time.time()
    done = env.run(command, timeout=PINGS * 0.2 + 30, raw=f"{name}.txt")
    sent, received, _, _ = read_ping(done.stdout)
    return sent, received, start


def curl(env: Env, name: str) -> tuple[int, str, str]:
    """curl --max-time 5 to the LAN host. Returns (exit code, stderr, body)."""
    body = env.raw / f"{name}.html"
    command = ["curl", "--max-time", "5", "-sS", "-o", str(body), f"http://{env.o.lan_host}/"]
    done = env.run(command, timeout=30, raw=f"{name}.txt")
    text = body.read_text(errors="replace") if body.exists() and body.stat().st_size else ""
    return done.returncode, done.stderr.strip(), text


# ---- the client program --------------------------------------------------------------------------


class VpnClient:
    """`busvpn client`, started by this script as root."""

    def __init__(self, env: Env, kind: str, index: int, keylog: Path | None = None) -> None:
        o = env.o
        argv = [o.busvpn, "client", "--config", o.config]
        if keylog is not None:
            argv += ["--keylog", str(keylog)]
        name = f"{kind}" if kind != "setup" else f"setup-{index:02d}"
        self.start = Start(kind, index, log=f"busvpn-client-{name}.log")
        env.starts.append(self.start)
        env.remember(self.start.log, argv)
        self.start.start_epoch = time.time()
        # No .pyc files into /opt/busvpn: nothing on this VM is changed for good.
        self.proc = Proc(
            env,
            f"busvpn client {name}",
            argv,
            env.raw / self.start.log,
            extra_env={"PYTHONDONTWRITEBYTECODE": "1"},
        )
        found = self.proc.wait_for(
            r"^(\d{4}-\d\d-\d\d \d\d:\d\d:\d\d),(\d{3}) INFO connected to ", 30
        )
        stamp = datetime.strptime(found[1], "%Y-%m-%d %H:%M:%S").timestamp() + int(found[2]) / 1000
        self.start.connected_epoch = stamp

    def stop(self) -> Start:
        """Ctrl+C of the client. Its last line must say that the VPN has stopped."""
        code = self.proc.stop(signal.SIGINT)
        self.start.end_epoch = time.time()
        self.start.exit_code = code
        lines = [line for line in self.proc.log.splitlines() if line.strip()]
        self.start.last_line = lines[-1] if lines else ""
        ended = re.search(r"session ended: (.*)", self.proc.log)
        self.start.summary = ended[1] if ended else ""
        return self.start

    def ended_well(self) -> str:
        """ "" if the client ended as it should, else what is wrong."""
        start = self.start
        if start.exit_code != 0:
            return f"exit code {start.exit_code}, not 0"
        if not re.search(rf"INFO {TUNNEL_GONE}$", start.last_line):
            return f"the last line is {start.last_line!r}, not 'The VPN has stopped: ...'"
        return ""


# ---- phase C0 and A: what a capture shows --------------------------------------------------------


@dataclass
class Plain:
    """What phase A measured outside the captures."""

    tun_sent: int = 0
    tun_received: int = 0
    tun_start: float = 0.0
    device_in: str = ""
    tx: int = 0
    rx: int = 0
    page_code: int = -1
    page_text: str = ""
    control_received: int = -1
    control_sent: int = 0
    device_out: str = ""
    curl_after: tuple[int, str] = (-1, "")
    stats: dict[str, CaptureStats] = field(default_factory=dict)
    client_log: str = ""
    ended: str = ""


def control_before(env: Env) -> None:
    o, report = env.o, env.report
    device = route_device(o.lan_host)
    code, error, _ = curl(env, "c0-curl")
    absent = not Path("/sys/class/net", o.tun_if).exists()
    env.facts["route_if_before"] = device
    report.verdict(
        "C0",
        code == 28 and "timed out" in error.lower() and device != o.tun_if and absent,
        f"before the start, `curl --max-time 5 http://{o.lan_host}/` ends with exit code {code} "
        f"('{error}'; expected 28, a timeout, which is how the private network answers without the "
        f"tunnel), the route to {o.lan_host} leads through {device} (not {o.tun_if}), and "
        f"{o.tun_if} {'does not exist' if absent else 'EXISTS'}",
    )


def phase_a(env: Env) -> Plain:
    """The client with the key log, a capture of the WAN from before its start, the marker ping,
    its end, and the same ping without the tunnel."""
    o = env.o
    plain = Plain()
    env.say("phase A: client with the debug key log, captures, marker ping")
    env.keylog = env.secret / "session-keys.txt"
    os.close(os.open(env.keylog, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600))
    route_if = env.facts["route_if_before"]
    wan = Capture(env, "a-wan", o.wan_if)  # before the client: the handshake is in it
    route = None
    if route_if not in (o.wan_if, o.tun_if):  # where a leak would go: only the private nets
        route = Capture(env, "a-route", route_if, PRIVATE_BPF)
    keylog = None if o.break_ == "no-key-log" else env.keylog
    client = VpnClient(env, "a", 1, keylog)
    env.say(f"  connected {client.start.millis:.0f} ms after the start of the command")
    tun = Capture(env, "a-tun0", o.tun_if)
    plain.device_in = route_device(o.lan_host)
    before = link_stats(o.tun_if)
    bind = {
        "ping-around-tunnel": o.wan_if,
        "ping-via-default-route": env.facts["route_if_before"],
    }.get(o.break_ or "", "")
    plain.tun_sent, plain.tun_received, plain.tun_start = marker_ping(env, "a-ping-tunnel", bind)
    after = link_stats(o.tun_if)
    if before and after:
        plain.tx = after["tx_packets"] - before["tx_packets"]
        plain.rx = after["rx_packets"] - before["rx_packets"]
    plain.page_code, _, plain.page_text = curl(env, "a-curl-tunnel")
    plain.stats["tun0"] = tun.stop()
    plain.stats["wan"] = wan.stop()
    if route:
        plain.stats["route"] = route.stop()

    def control() -> None:
        # The client has ended, so the packets for the LAN follow the default route (F1).
        deadline = time.monotonic() + 5
        while route_device(o.lan_host) == o.tun_if and time.monotonic() < deadline:
            time.sleep(0.05)  # until the kernel has removed the route with tun0
        plain.device_out = route_device(o.lan_host)
        capture = Capture(env, "a-control", plain.device_out, PRIVATE_BPF)
        plain.control_sent, plain.control_received, _ = marker_ping(env, "a-ping-control")
        code, error, _ = curl(env, "a-curl-after")
        plain.curl_after = (code, error)
        plain.stats["control"] = capture.stop()

    if o.break_ == "control-in-tunnel":
        control()
        client.stop()
    else:
        client.stop()
        control()
    plain.ended = client.ended_well()
    plain.client_log = client.proc.log
    env.facts["tun_capture"] = tun.path.name
    return plain


def judge_handshake(env: Env, pcap: Path, client_log: str) -> None:
    """V1: what somebody on the wire reads of the handshake."""
    shark, report = env.shark, env.report
    hellos = "tls.handshake.type==1 || tls.handshake.type==2"
    client_ip, server_ip = env.facts["wan_ip"], env.o.server

    seen = handshake_messages(
        shark.rows(pcap, "v1-handshake", "tls.handshake", "ip.src", "tls.handshake.type")
    )
    text = ", ".join(f"{name_of(kind)} from the {who(env, src)}" for src, kind in seen) or "nothing"
    report.verdict(
        "V1.1",
        seen == [(client_ip, 1), (server_ip, 2)],
        f"handshake messages readable on {env.o.wan_if}: {text} (expected exactly these two)",
        "v1-handshake",
    )
    versions = dict(
        shark.rows(
            pcap, "v1-versions", hellos, "ip.src", "tls.handshake.extensions.supported_version"
        )
    )
    offered, chosen = versions.get(client_ip), versions.get(server_ip)
    report.verdict(
        "V1.2",
        offered == "0x0304" and chosen == "0x0304",
        f"TLS version (supported_versions): the ClientHello offers {offered or 'none'} and the "
        f"ServerHello chose {chosen or 'none'}; expected 0x0304 (TLS 1.3) and nothing else",
        "v1-versions",
    )
    shares = dict(
        shark.rows(pcap, "v1-group", hellos, "ip.src", "tls.handshake.extensions_key_share_group")
    )
    verbose = shark.verbose(pcap, "v1-serverhello-verbose", "tls.handshake.type==2")
    group = shares.get(server_ip, "")
    named = re.search(rf"Group: (\S+) \({re.escape(group)}\)", verbose)
    report.verdict(
        "V1.3",
        group == "4588",
        f"key exchange group of the ServerHello: {group} = {named[1] if named else '?'} (tshark's "
        f"name), expected 4588 = {GROUPS[4588]}; the ClientHello offered key shares for "
        f"{shares.get(client_ip)}",
        "v1-group",
        "v1-serverhello-verbose",
    )
    suite = shark.rows(pcap, "v1-suite", "tls.handshake.type==2", "tls.handshake.ciphersuite")
    code = suite[0][0] if suite else ""
    suite_name = re.search(rf"Cipher Suite: (\w+) \({re.escape(code)}\)", verbose)
    own = re.search(r"TLSv1\.3 (TLS_\w+)\)", client_log)
    report.verdict(
        "V1.4",
        code in SUITES and suite_name is not None and own is not None and own[1] == suite_name[1],
        f"cipher suite of the ServerHello: {code} = {suite_name[1] if suite_name else '?'}; the "
        f"log of the client says {own[1] if own else 'nothing'}",
        "v1-suite",
        "v1-serverhello-verbose",
    )
    sni = shark.rows(
        pcap, "v1-sni", "tls.handshake.type==1", "tls.handshake.extensions_server_name"
    )
    name = sni[0][0] if sni else ""
    found = name == env.facts["settings"].get("server_name")
    state = "CONFIRMED (PASS: the weakness is there, as documented)" if found else "NOT found"
    report.verdict(
        "V1.5",
        found,
        f"limitation {state}: the server name '{name}' is in the ClientHello in plaintext (SNI), "
        "so anybody on the wire sees which name the client connects to",
        "v1-sni",
    )


def classify(row: list[str]) -> tuple[str, str, str]:
    """(protocol, port, destination) of a row of 'other' frames, for BACKGROUND and the listing."""
    src4, dst4, src6, dst6, proto, tport, uport = (row + [""] * 7)[:7]
    dst = dst4 or dst6
    if proto == "2":
        return "igmp", "", ""
    if uport:
        return "udp", uport, dst
    if tport:
        return "tcp", tport, dst
    return f"ip-proto-{proto}" if proto else "ipv6", "", dst


def describe(frames: list[tuple[str, str, str]]) -> str:
    counts: dict[tuple[str, str, str], int] = {}
    for key in frames:
        counts[key] = counts.get(key, 0) + 1
    top = sorted(counts.items(), key=lambda item: -item[1])[:6]
    return "; ".join(
        f"{n} x {proto} {port} to {dst}".replace("  ", " ") for (proto, port, dst), n in top
    )


def judge_marker(env: Env, plain: Plain) -> None:
    """V2: the marker is inside the tunnel and not on the wire; and the positive control."""
    shark, report, o = env.shark, env.report, env.o
    wan, tun = env.pcaps / "a-wan.pcap", env.pcaps / "a-tun0.pcap"
    client_ip = env.facts["wan_ip"]

    report.verdict(
        "V2.0",
        plain.page_code == 0 and o.page_text in plain.page_text,
        f"control, inside the tunnel the same `curl http://{o.lan_host}/` works: exit code "
        f"{plain.page_code}, the page holds {o.page_text!r}: {o.page_text in plain.page_text}",
    )
    inside = shark.count(tun, "v2-tun-marker", MARKER_FILTER)
    report.verdict(
        "V2.1",
        inside == 2 * PINGS and plain.tun_received == PINGS and plain.device_in == o.tun_if,
        f"marker on {o.tun_if}: {inside} frames (expected {2 * PINGS}: {PINGS} requests and "
        f"{PINGS} replies); {plain.tun_received}/{plain.tun_sent} pings answered; {o.tun_if} "
        f"counted {plain.tx} packets sent and {plain.rx} received; the route to {o.lan_host} leads "
        f"through {plain.device_in}",
        "v2-tun-marker",
    )
    on_wan = shark.count(wan, "v2-wan-marker", MARKER_FILTER)
    private = shark.count(wan, "v2-wan-private", PRIVATE)
    others = shark.rows(
        wan,
        "v2-wan-other",
        f"(ip && !(tcp.port=={PORT})) || (ipv6 && !icmpv6)",
        "ip.src",
        "ip.dst",
        "ipv6.src",
        "ipv6.dst",
        "ip.proto",
        "tcp.dstport",
        "udp.dstport",
        "tcp.srcport",
    )
    peers = env.facts["ssh_peers"]
    bad, background, ssh = [], [], 0
    for row in others:
        proto, port, dst = classify(row[:7])
        row_all = row + [""] * 8
        if proto == "tcp" and "22" in (port, row_all[7]) and any(peer in row[:4] for peer in peers):
            ssh += 1  # the SSH session of the user who runs this script
        elif (proto, port, dst) in BACKGROUND:
            background.append((proto, port, dst))
        else:
            bad.append((proto, port, dst))
    route_frames = 0
    if "route" in plain.stats:
        route_frames = shark.count(env.pcaps / "a-route.pcap", "v2-route-private", "frame")
    data = {
        role: sum(
            int(length)
            for (length,) in shark.rows(
                wan,
                f"v2-wan-data-{role}",
                f"ip.src=={ip} && tcp.len>0 && frame.time_epoch>={plain.tun_start:.6f}",
                "tcp.len",
            )
        )
        for role, ip in (("client", client_ip), ("server", o.server))
    }
    need = PINGS * BYTES_PER_PING
    extra = ""
    if ssh:
        extra += f"; {ssh} frames of the SSH session of this script's user are not counted"
    if background:
        extra += f"; link-local discovery of the VM itself, not counted: {describe(background)}"
    report.verdict(
        "V2.2",
        on_wan == 0
        and private == 0
        and not bad
        and route_frames == 0
        and min(data.values()) >= need,
        f"marker on the wire ({o.wan_if}) while the tunnel is up: {on_wan} frames; frames with a "
        f"10.10.x.x address: {private}; other IPv4 and IPv6 frames that are not TCP port {PORT} or "
        f"ICMPv6: {len(bad)}"
        + (f" ({describe(bad)})" if bad else "")
        + (
            f"; frames of the private networks on {env.facts['route_if_before']} (the interface of "
            f"the default route, capture filter '{PRIVATE_BPF}'): {route_frames}"
            if "route" in plain.stats
            else ""
        )
        + f"{extra}; from the start of the ping the wire carried {data['client']} bytes of TLS "
        f"data to the server and {data['server']} back ({PINGS} pings need at least {need} "
        "each way)",
        "v2-wan-marker",
        "v2-wan-private",
        "v2-wan-other",
        "v2-wan-data-client",
        "v2-wan-data-server",
    )
    sent = shark.count(env.pcaps / "a-control.pcap", "v2-control-marker", MARKER_FILTER)
    # The ICMP frames only: the curl that follows sends its SYN again and again to the same host.
    sent_private = shark.count(
        env.pcaps / "a-control.pcap", "v2-control-private", f"{PRIVATE} && icmp"
    )
    code_after, error_after = plain.curl_after
    report.verdict(
        "V2.3",
        sent == PINGS
        and sent_private == PINGS
        and plain.control_received == 0
        and plain.device_out != o.tun_if
        and code_after == 28
        and "timed out" in error_after.lower(),
        f"positive control, the same ping without the tunnel: the route to {o.lan_host} leads "
        f"through {plain.device_out} (the client has ended, not {o.tun_if}); marker on that "
        f"interface {sent} frames (expected {PINGS}, the requests), frames with a 10.10.x.x "
        f"address {sent_private}; {plain.control_received}/{plain.control_sent} answered "
        f"(expected 0: the "
        f"LAN is unreachable without the tunnel); `curl` ends with exit code {code_after} "
        f"('{error_after}', expected 28). The filter of V2.2 finds the marker here, so its zero "
        "there means something",
        "v2-control-marker",
        "v2-control-private",
    )


def certificates_sent(
    env: Env, pcap: Path, keylog: Path, sender: str, tag: str
) -> tuple[int, list[bytes]] | str:
    """(message type, DER certificates) that `sender` sent, or why there are none. A Certificate
    (11) is read as it is. A CompressedCertificate (25, RFC 8879) is unpacked here, because
    tshark 4.4 shows only its compressed bytes."""
    plain = env.shark.rows(
        pcap,
        f"{tag}-certificate",
        f"tls.handshake.type==11 && ip.src=={sender}",
        "tls.handshake.certificate",
        keylog=keylog,
    )
    if plain:
        return 11, [bytes.fromhex(item) for item in plain[0][0].split(",")]
    packed = env.shark.rows(
        pcap,
        f"{tag}-compressed",
        f"tls.handshake.type==25 && ip.src=={sender}",
        "tls.compress_certificate.algorithm",
        "tls.compress_certificate.uncompressed_length",
        "tls.compress_certificate.compressed_certificate_message",
        keylog=keylog,
    )
    if not packed:
        return f"no Certificate (11) and no CompressedCertificate (25) from the {who(env, sender)}"
    algorithm, length, data = packed[0]
    if algorithm != "1":  # 1 is zlib; brotli and zstd are not in the standard library
        return f"CompressedCertificate with algorithm {algorithm}; only zlib (1) can be unpacked"
    unpacker = zlib.decompressobj()
    body = unpacker.decompress(bytes.fromhex(data), int(length) + 1)  # bounded: foreign data
    if len(body) != int(length) or not unpacker.eof:
        return f"CompressedCertificate does not unpack to the announced {length} bytes"
    return 25, certificate_list(body)


def fingerprint_of_file(path: str) -> str:
    """sha256 of the first certificate of a PEM file, in openssl's notation (AA:BB:...)."""
    text = Path(path).read_text()
    first = re.search(r"-----BEGIN CERTIFICATE-----.*?-----END CERTIFICATE-----", text, re.DOTALL)
    if not first:
        raise RuntimeError(f"no certificate in {path}")
    digest = hashlib.sha256(ssl.PEM_cert_to_DER_cert(first[0])).hexdigest().upper()
    return ":".join(digest[i : i + 2] for i in range(0, len(digest), 2))


def judge_certificates(env: Env) -> None:
    """V3: with the key log the encrypted part of the handshake can be read. V3.0 is the control."""
    shark, report = env.shark, env.report
    pcap = env.pcaps / "a-wan.pcap"
    keylog = env.keylog
    assert keylog is not None
    lines = sum(1 for _ in keylog.open("rb"))
    env.keylog_lines = lines
    advice = f"the key log has {lines} lines" + ("" if lines else ", was --keylog given?")
    client_ip, server_ip = env.facts["wan_ip"], env.o.server

    types = " || ".join(f"tls.handshake.type=={kind}" for kind in (11, 13, 15, 25))
    hidden = shark.count(pcap, "v3-control", types)
    report.verdict(
        "V3.0",
        hidden == 0,
        f"control, this capture read without the key log: {hidden} frames with Certificate (11), "
        "CertificateRequest (13), CertificateVerify (15) or CompressedCertificate (25)",
        "v3-control",
    )
    every = shark.rows(
        pcap, "v3-handshake", "tls.handshake", "ip.src", "tls.handshake.type", keylog=keylog
    )
    sequence = " ".join(
        f"{who(env, src)[0]}>{name_of(kind)}" for src, kind in handshake_messages(every)
    )
    report.say(f"            with the key log the handshake reads: {sequence}")
    request = shark.rows(
        pcap,
        "v3-certificaterequest",
        "tls.handshake.type==13",
        "ip.src",
        "tls.compress_certificate.algorithm",
        keylog=keylog,
    )
    compression = request[0][1] if request else ""
    report.verdict(
        "V3.1",
        len(request) == 1 and request[0][0] == server_ip,
        f"CertificateRequest (13) from the server: {len(request)} message(s)"
        + (
            ", the server asks the client for a certificate and offers certificate compression "
            f"with algorithms {compression} (1 is zlib, 3 is zstd)"
            if len(request) == 1
            else ""
        )
        + f" ({advice})",
        "v3-certificaterequest",
    )
    ca = env.facts["ca"]
    root_subject = x509(["-in", str(ca)])[0]
    for ident, sender, role, file in (
        ("V3.2", server_ip, "server", None),
        ("V3.3", client_ip, "client", env.facts["cert"]),
    ):
        sent = certificates_sent(env, pcap, keylog, sender, f"v3-{role}")
        if isinstance(sent, str):
            report.verdict(
                ident,
                False,
                f"certificate of the {role}: {sent} ({advice})",
                f"v3-{role}-certificate",
            )
            continue
        kind, blobs = sent
        chain = [x509(["-inform", "DER"], blob) for blob in blobs]
        steps = " <- ".join(f"{common_name(s)} (issued by {common_name(i)})" for s, i, _ in chain)
        # The server's file is not on this VM; the client's is, so only that leaf can be compared.
        same = file is None or chain[0][2] == fingerprint_of_file(file)
        report.verdict(
            ident,
            same and chain[-1][1] == root_subject and all(s != i for s, i, _ in chain),
            f"certificate of the {role}: {name_of(kind)} from the {role}"
            + (", compressed with zlib (RFC 8879) and unpacked here" if kind == 25 else "")
            + f"; chain of {len(chain)}: {steps}; no self-signed root is sent; the leaf has the "
            f"sha256 fingerprint {chain[0][2][:23]}..."
            + (f" of {Path(file).name}" if file else " (the server's file is not on this VM)"),
            f"v3-{role}-certificate" if kind == 11 else f"v3-{role}-compressed",
        )
    verify = shark.rows(
        pcap, "v3-certificateverify", "tls.handshake.type==15", "ip.src", keylog=keylog
    )
    senders = sorted(who(env, src) for src, *_ in verify)
    report.verdict(
        "V3.4",
        senders == ["client", "server"],
        f"CertificateVerify (15) from: {', '.join(senders) or 'nobody'}; each side proves that it "
        f"holds the key of its certificate ({advice})",
        "v3-certificateverify",
    )


def judge_phase_a(env: Env, plain: Plain) -> None:
    report = env.report
    # The capture of the default route's interface looks for private addresses that must not be
    # there, so empty is the right result. That it can see them is shown by V2.3, same filter.
    broken = [
        name
        for name, stats in plain.stats.items()
        if stats.dropped or (stats.captured == 0 and name != "route")
    ]
    if env.o.break_ in ("ping-around-tunnel", "ping-via-default-route"):
        broken = [name for name in broken if name != "tun0"]  # nothing is on tun0, as meant
    shown = ", ".join(
        f"{name} {stats.captured} captured, {stats.dropped} dropped"
        for name, stats in plain.stats.items()
    )
    report.verdict(
        "V0",
        not broken,
        f"captures of phase A are complete: {shown}"
        + (f"; LOST OR EMPTY: {broken}" if broken else ""),
    )
    judge_handshake(env, env.pcaps / "a-wan.pcap", plain.client_log)
    judge_marker(env, plain)
    judge_certificates(env)
    report.verdict(
        "E1",
        not plain.ended,
        "the client of phase A ended on SIGINT: "
        + (plain.ended or f"exit code 0, last line '{env.starts[0].last_line[24:]}'"),
    )


def delete_keylog(env: Env) -> None:
    """K1: the key log is gone as soon as it has been used."""
    path = env.keylog
    assert path is not None
    if env.o.break_ != "keep-keylog":
        path.unlink(missing_ok=True)
        shutil.rmtree(env.secret, ignore_errors=True)
    env.report.verdict(
        "K1",
        not path.exists() and not env.secret.exists(),
        f"the TLS key log ({env.keylog_lines} lines, used by V3 only) is deleted: "
        + ("it is gone" if not path.exists() else f"IT IS STILL THERE: {path.name}")
        + "; it was in a private directory that is not part of the tar",
    )


# ---- phase S1, B: the figures --------------------------------------------------------------------


def series_setup(env: Env) -> None:
    env.say(f"set-up time: {env.plan.setup_runs} client starts")
    for index in range(1, env.plan.setup_runs + 1):
        client = VpnClient(env, "setup", index)
        client.stop()
        env.say(f"  start #{index}: {client.start.millis:5.0f} ms from the start to 'connected'")


def judge_setup(env: Env) -> None:
    starts = [s for s in env.starts if s.kind == "setup"]
    bad = [
        f"#{s.index} exit {s.exit_code}, last line {s.last_line!r}"
        for s in starts
        if s.exit_code != 0
    ]
    millis = sorted(s.millis for s in starts)
    env.report.verdict(
        "S1",
        len(starts) == env.plan.setup_runs and not bad,
        f"every start of the client reached 'connected' ({len(starts)} starts) and ended on "
        f"SIGINT with exit code 0"
        + (f"; PROBLEMS: {bad}" if bad else "")
        + (
            f"; {statistics.median(millis):.0f} ms median, {millis[0]:.0f} to {millis[-1]:.0f}"
            if millis
            else ""
        ),
    )


def iperf_target(env: Env, path: str) -> str:
    """The address that iperf3 connects to. Two breakages swap the paths."""
    if env.o.break_ == "tunnel-bypass" and path == "tunnel":
        path = "baseline"
    if env.o.break_ == "baseline-through-tunnel" and path == "baseline":
        path = "tunnel"
    return str(env.o.lan_host if path == "tunnel" else env.o.server)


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


def wait_load(env: Env, path: str, limit: float = 10.0) -> bool:
    """Wait until iperf3 sends at speed (more than 1 MB/s on the interface of its path), the
    condition that the loaded ping waits for. False if it never did within `limit` seconds."""
    device = env.o.tun_if if path == "tunnel" else env.o.wan_if
    deadline = time.monotonic() + limit
    last = link_stats(device)
    while time.monotonic() < deadline:
        time.sleep(0.1)  # the length of the window of the rate, not a wait for something
        now = link_stats(device)
        if last and now and now["tx_bytes"] - last["tx_bytes"] > 100_000:
            return True
        last = now
    return False


def measure(
    env: Env, series: str, path: str, direction: str, index: int, ping_count: int = 0
) -> Run:
    """One iperf3 run on a path with the counters around it. With ping_count the ping of the
    loaded series runs next to it, from the moment the load is at speed."""
    target = iperf_target(env, path)
    seconds = (
        env.plan.load_seconds if ping_count else (1 if series == "probe" else env.plan.seconds)
    )
    raw = f"iperf3-{series}-{path}-{direction}-{index:02d}.json"
    command = ["iperf3", "-c", target, "-t", str(seconds), "-J"]
    command += ["-R"] if direction == "rev" else []
    run = Run(series, path, direction, index, target, shlex.join(command), raw)
    ping = pinger = None
    for attempt in (1, 2):
        run.attempts = attempt
        run.quiet = wait_quiet(env.quiet_limit)
        before = take(env, procs_first=False)
        env.remember(raw, command)
        run.start_epoch = time.time()
        iperf = Proc(
            env,
            "iperf3 client",
            ["timeout", "-k", "3", str(seconds + 30), *command],
            env.raw / f"{raw}.stderr",
            stdout=env.raw / raw,
        )
        if ping_count:
            loaded = wait_load(env, path)
            ping = PingRun("loaded", path, index, target)
            command_ping = ping_command(target, ping_count, 2.0)
            ping.command = shlex.join(command_ping)
            ping.raw = f"ping-loaded-{path}-{index:02d}.txt"
            ping.quiet = run.quiet
            ping.start_epoch = time.time()
            pinger = Proc(env, "ping under load", command_ping, env.raw / ping.raw)
            if not loaded:
                ping.checks["R4"] = "the load did not reach 1 MB/s before the ping started"
        code = iperf.wait(seconds + 60)
        after = take(env, procs_first=True)
        run.end_epoch = time.time()
        if env.client and not env.client.proc.alive:
            raise RuntimeError(env.client.proc.failure("the client ended during the run"))
        stdout = (env.raw / raw).read_text()
        data, run.error = read_iperf(stdout, iperf.log, code)
        if "busy" in run.error and attempt == 1 and not ping_count:
            (env.raw / f"{raw}.attempt1").write_text(stdout)  # kept: a retry is not hidden
            time.sleep(1.0)  # the iperf3 server of the last run has not finished yet
            continue
        break
    if ping is not None and pinger is not None:
        pinger.wait(60)
        ping.end_epoch = time.time()
        read_into(env, ping, pinger.log)
        ping.checks.setdefault("R4", no_reply_at_all(ping))
        ping.tun, ping.wan = grown(before.tun, after.tun), grown(before.wan, after.wan)
        env.pings.append(ping)
        show_ping(env, ping)
    if not run.error:
        received = data["end"]["sum_received"]
        run.mbit = received["bits_per_second"] / 1e6
        run.payload = received["bytes"]
        run.retransmits = data["end"]["sum_sent"].get("retransmits", -1)
    run.wall = after.at - before.at
    run.ticks_client = after.ticks - before.ticks
    run.vm_ticks = after.cpu[0] - before.cpu[0]
    run.tun, run.wan = grown(before.tun, after.tun), grown(before.wan, after.wan)
    run.outer = grown(before.outer, after.outer)
    judge(env, run)
    env.iperf.append(run)
    show_run(env, run)
    return run


def went_through_tunnel(run: Run, fwd: bool) -> str:
    """R1. The data crossed tun0 in its direction, the TCP connection to port 8443 carried at least
    as many bytes, and so did the interface towards the server. The kernel's counters include the
    headers, so they exceed iperf3's payload; they cannot be smaller."""
    if not run.tun:
        return "tun0 does not exist"
    if not run.outer:
        return f"no TCP connection to port {PORT} (or a new one) to compare"
    side = "tx" if fwd else "rx"  # the tx of tun0 is what the client program reads from it
    key = "acked" if fwd else "received"
    problems = []
    if run.tun[f"{side}_bytes"] < run.payload:
        problems.append(
            f"tun0 {side} grew by {run.tun[f'{side}_bytes']} bytes, iperf3 moved {run.payload}"
        )
    if run.outer[key] < run.payload:
        problems.append(
            f"port {PORT} carried {run.outer[key]} bytes ({key}), iperf3 moved {run.payload}"
        )
    if run.wan.get(f"{side}_bytes", 0) < run.payload:
        counted = run.wan.get(f"{side}_bytes", 0)
        problems.append(
            f"the interface towards the server counted {counted} bytes, iperf3 moved {run.payload}"
        )
    return "; ".join(problems)


def stayed_out_of_tunnel(run: Run) -> str:
    """R2. tun0 did not move at all, the connection to port 8443 carried only keepalives, and the
    bytes did cross the interface towards the server."""
    if not run.tun:
        return "tun0 does not exist, so there is nothing to compare"
    problems = []
    if any(run.tun.values()):
        problems.append(f"tun0 counted {run.tun}")
    kept = run.outer.get("acked", 0) + run.outer.get("received", 0)
    if kept > 4096:  # a keepalive is 25 bytes every 5 s
        problems.append(f"the connection to port {PORT} carried {kept} bytes")
    wan = run.wan.get("rx_bytes", 0) + run.wan.get("tx_bytes", 0)
    if wan < run.payload:
        problems.append(
            f"the interface towards the server counted {wan} bytes, iperf3 moved {run.payload}"
        )
    return "; ".join(problems)


def cpu_sane(path: str, ticks: int, wall: float) -> str:
    """R5. The CPU time that is read belongs to the program: busy while the tunnel carries data at
    full speed, idle while the baseline does."""
    percent = 100 * ticks / TICKS / wall
    if path == "tunnel" and percent < 20:
        return f"the client program was at {percent:.1f} % of a core during full speed"
    if path == "baseline" and percent > 5:
        return f"the client program was at {percent:.1f} % of a core during the baseline"
    return ""


def judge(env: Env, run: Run) -> None:
    checks = run.checks
    checks["R4"] = run.error
    checks["R6"] = "" if run.quiet <= QUIET else f"this VM was {run.quiet:.0%} busy at the start"
    if run.error or run.series == "probe":
        return
    if run.path == "tunnel":
        checks["R1"] = went_through_tunnel(run, run.direction == "fwd")
    else:
        checks["R2"] = stayed_out_of_tunnel(run)
    if run.series == "throughput":
        checks["R5"] = cpu_sane(run.path, run.ticks_client, run.wall)


def show_run(env: Env, run: Run) -> None:
    cpu = ""
    if run.series == "throughput" and run.wall:
        cpu = f"  cpu client {100 * run.ticks_client / TICKS / run.wall:3.0f} %"
    retr = f"  retransmits {run.retransmits}" if run.retransmits >= 0 else ""
    result = f"{run.mbit:8.1f} Mbit/s" if not run.error else "     (no result)"
    again = "  (second attempt)" if run.attempts > 1 else ""
    env.report.progress(f"  {run.name:<34}{result}{retr}{cpu}{again}")
    for ident, text in run.checks.items():
        if text:
            env.report.say(f"      problem {ident}: {text}")


def read_into(env: Env, run: PingRun, text: str) -> None:
    run.sent, run.received, run.rtts, run.summary = read_ping(text)
    if not run.raw:
        run.raw = f"ping-{run.series}-{run.path}-{run.index:02d}.txt"
    (env.raw / run.raw).write_text(f"$ {run.command}\n{text}")
    env.remember(run.raw, shlex.split(run.command))


def show_ping(env: Env, run: PingRun) -> None:
    stat = (
        f"avg {run.summary['avg']:.3f} ms  mdev {run.summary['mdev']:.3f} ms"
        if run.summary
        else "(no summary)"
    )
    env.report.progress(f"  {run.name:<34}{stat}  {run.received}/{run.sent} answered")
    for ident, text in run.checks.items():
        if text:
            env.report.say(f"      problem {ident}: {text}")


def no_reply_at_all(run: PingRun) -> str:
    """R4 for the loaded ping: while iperf3 fills the tunnel, tun0 drops what does not fit (the
    backpressure of link.py), so a lost request is a result and not a failure. It fails only if the
    tool failed: nothing sent, no reply at all, or no summary line."""
    if run.sent == 0:
        return "ping sent no request"
    if run.received == 0:
        return f"none of {run.sent} requests got an answer"
    if not run.summary:
        return "ping printed replies but no summary line"
    return ""


def measure_ping(env: Env, path: str, index: int) -> None:
    """ping -c N -i 0.2 on a path; the counters tell which way it went."""
    target = iperf_target(env, path)
    run = PingRun("idle", path, index, target)
    run.quiet = wait_quiet(env.quiet_limit)
    command = ping_command(target, env.plan.pings, 1.0)
    run.command = shlex.join(command)
    before = take(env, procs_first=False)
    run.start_epoch = time.time()
    done = env.run(command, timeout=env.plan.pings * 0.2 + 60)
    run.end_epoch = time.time()
    after = take(env, procs_first=True)
    read_into(env, run, done.stdout)
    run.tun = grown(before.tun, after.tun)
    run.wan = grown(before.wan, after.wan)
    judge_ping(env, run)
    env.pings.append(run)
    show_ping(env, run)


def judge_ping(env: Env, run: PingRun) -> None:
    checks = run.checks
    checks["R4"] = (
        ""
        if run.received == run.sent
        else f"{run.sent - run.received} of {run.sent} requests got no answer"
    )
    checks["R6"] = "" if run.quiet <= QUIET else f"this VM was {run.quiet:.0%} busy at the start"
    if run.path == "tunnel":
        if not run.tun:
            checks["R1"] = "tun0 does not exist"
        else:
            short = run.tun["tx_packets"] < run.sent or run.tun["rx_packets"] < run.received
            checks["R1"] = (
                f"tun0 counted {run.tun}, ping sent {run.sent} and got {run.received}"
                if short
                else ""
            )
    elif not run.tun:
        checks["R2"] = "tun0 does not exist, so there is nothing to compare"
    elif any(run.tun.values()) or run.wan.get("tx_packets", 0) < run.sent:
        sent = run.wan.get("tx_packets", 0)
        checks["R2"] = (
            f"tun0 counted {run.tun}, the interface sent {sent} packets, ping sent {run.sent}"
        )
    else:
        checks["R2"] = ""


def series_figures(env: Env) -> None:
    o, plan = env.o, env.plan
    env.say("phase B: the client without key log; probes, then throughput and ping")
    env.client = VpnClient(env, "b", 1)
    env.say(f"  connected {env.client.start.millis:.0f} ms after the start of the command")
    for path in ("baseline", "tunnel"):  # does each target answer? (not part of the figures)
        probe = measure(env, "probe", path, "fwd", 1)
        if probe.error:
            raise RuntimeError(
                f"iperf3 to {probe.target} ({path}) does not work: {probe.error}. Is server.py "
                "running on the server VM, and did it start both iperf3 servers?"
            )
    burner = None
    if o.break_ == "busy-vm":  # R6 has to fail: one CPU of this VM is busy
        burner = subprocess.Popen([sys.executable, "-c", "while True: pass"])
        env.quiet_limit = 1.0
    try:
        env.say("throughput")
        for index in range(1, plan.runs + 1):
            for direction in ("fwd", "rev"):
                for path in ("baseline", "tunnel"):
                    measure(env, "throughput", path, direction, index)
    finally:
        if burner:
            burner.terminate()
            burner.wait(timeout=10)
            env.quiet_limit = 5.0
    env.say("idle ping")
    for index in range(1, plan.runs + 1):
        for path in ("baseline", "tunnel"):
            measure_ping(env, path, index)
    env.say("ping next to iperf3")
    for index in range(1, plan.runs + 1):
        for path in ("baseline", "tunnel"):
            measure(env, "loaded", path, "fwd", index, ping_count=plan.load_pings)


def judge_figures(env: Env) -> None:
    report = env.report
    everything: list[Run | PingRun] = [*env.iperf, *env.pings]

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

    def span(values: list[float], digits: int = 2) -> str:
        return f"{min(values):.{digits}f} to {max(values):.{digits}f}" if values else "-"

    tunnel = [
        r
        for r in env.iperf
        if r.path == "tunnel" and not r.error and r.payload and r.tun and r.series != "probe"
    ]
    side = {"fwd": ("tx_bytes", "acked"), "rev": ("rx_bytes", "received")}
    through = [r.tun[side[r.direction][0]] / r.payload for r in tunnel]
    carried = [r.outer[side[r.direction][1]] / r.payload for r in tunnel if r.outer]
    result(
        "R1",
        f"every tunnel run went through the tunnel (#n runs and pings): tun0 counted "
        f"{span(through)} times the iperf3 payload and the TCP connection to port {PORT} "
        f"{span(carried)} times it (never less; the rest is headers and TLS), and the interface "
        f"towards the server carried at least the payload too",
    )
    baseline = [
        r for r in env.iperf if r.path == "baseline" and not r.error and r.series != "probe"
    ]
    moved = max((sum(r.tun.values()) for r in baseline), default=0)
    kept = max((r.outer.get("acked", 0) + r.outer.get("received", 0) for r in baseline), default=0)
    result(
        "R2",
        f"every baseline run stayed out of the tunnel (#n runs and pings): the counters of tun0 "
        f"grew by at most {moved} packets and bytes, the connection to port {PORT} carried at most "
        f"{kept} bytes (keepalives), and the interface towards the server carried the payload",
    )
    result(
        "R4",
        "no run failed silently: all #n iperf3 runs and pings gave a result (the idle ping was "
        "answered in full; the loaded ping got at least one answer, its lost share is a result)"
        + (
            f"; {sum(r.attempts > 1 for r in env.iperf)} run(s) needed a second attempt, the "
            "iperf3 server was still busy (the first attempt is kept in raw/)"
            if any(r.attempts > 1 for r in env.iperf)
            else ""
        ),
    )
    cpu = {
        path: [
            100 * r.ticks_client / TICKS / r.wall
            for r in env.iperf
            if r.series == "throughput" and r.path == path and not r.error
        ]
        for path in ("tunnel", "baseline")
    }
    result(
        "R5",
        f"the CPU time belongs to the client program (#n runs): {span(cpu['tunnel'], 0)} % of a "
        f"core in the tunnel runs, {span(cpu['baseline'], 1)} % in the baseline runs",
    )
    result(
        "R6",
        "this VM was quiet before every run (#n runs, at most 5 % busy); the other VM is not "
        "looked at",
    )


# ---- the summary ---------------------------------------------------------------------------------


def triple(values: list[float], digits: int = 1) -> str:
    """median (smallest to largest), the form of every cell."""
    if not values:
        return "-"
    low, high, middle = min(values), max(values), statistics.median(values)
    return f"{middle:.{digits}f} ({low:.{digits}f} to {high:.{digits}f})"


def percentile(values: list[float], share: float) -> float:
    ordered = sorted(values)
    return ordered[min(len(ordered) - 1, math.ceil(share * len(ordered)) - 1)] if ordered else 0.0


def summary_text(env: Env) -> str:
    """The tables, from the runs only. Median, then the smallest and the largest in brackets."""
    plan = env.plan
    ok = [r for r in env.iperf if not r.error and r.series == "throughput"]
    lines = [
        f"# T23 client side: {LABEL}",
        "",
        "Every cell is the median of the runs, then the smallest and the largest value in",
        "brackets. No run was removed; a run with an error is in `results.json` with its reason",
        "and is not in a table.",
        "",
        f"## Throughput, iperf3 -t {plan.seconds}, Mbit/s",
        "",
        "| Path | Direction | n | Mbit/s | Retransmits | CPU of the client, % of a core | Runs |",
        "| :- | :- | :- | :- | :- | :- | :- |",
    ]
    for direction in ("fwd", "rev"):
        for path in ("baseline", "tunnel"):
            runs = [r for r in ok if r.path == path and r.direction == direction]
            retransmits = [float(r.retransmits) for r in runs if r.retransmits >= 0]
            cpu = [100 * r.ticks_client / TICKS / r.wall for r in runs]
            lines.append(
                f"| {path} | {direction} | {len(runs)} | {triple([r.mbit for r in runs])} | "
                f"{triple(retransmits, 0)} | {triple(cpu, 0)} | "
                f"{' '.join(f'{r.mbit:.0f}' for r in runs)} |"
            )
    lines += [
        "",
        f"## Latency, ping -c {plan.pings} -i 0.2, milliseconds",
        "",
        "| Series | Path | n | avg of a run | mdev of a run | Pooled median | Pooled 99 % | Got |",
        "| :- | :- | :- | :- | :- | :- | :- | :- |",
    ]
    for series in ("idle", "loaded"):
        for path in ("baseline", "tunnel"):
            pings = [r for r in env.pings if r.series == series and r.path == path and r.summary]
            rtts = [x for r in pings for x in r.rtts]
            if not rtts:
                lines.append(f"| {series} | {path} | 0 | - | - | - | - | - |")
                continue
            avg = triple([r.summary["avg"] for r in pings], 3)
            mdev = triple([r.summary["mdev"] for r in pings], 3)
            answered = f"{sum(r.received for r in pings)} of {sum(r.sent for r in pings)}"
            lines.append(
                f"| {series} | {path} | {len(pings)} | {avg} | {mdev} | "
                f"{statistics.median(rtts):.3f} | {percentile(rtts, 0.99):.3f} | {answered} |"
            )
    starts = [s.millis for s in env.starts if s.kind == "setup"]
    order = " ".join(f"{x:.0f}" for x in starts)
    lines += [
        "",
        "## Set-up time of the client, milliseconds",
        "",
        f"{len(starts)} starts, from the start of the command (Python started directly as root,",
        f"no sudo) to the log line 'connected to': {triple(starts, 0)}; in order: {order}.",
        f"The start of phase A took {env.starts[0].millis:.0f} ms (capture and key log running).",
        "",
    ]
    return "\n".join(lines)


# ---- the end -------------------------------------------------------------------------------------


def judge_end(env: Env) -> None:
    client = env.client
    if client is not None:
        wrong = client.ended_well()
        env.report.verdict(
            "E2",
            not wrong,
            "the client of phase B ended on SIGINT: "
            + (wrong or f"exit code 0, last line '{client.start.last_line[24:]}'"),
        )


def final_checks(env: Env, before: dict[str, str]) -> None:
    """After the client has ended: the private network is unreachable again, tun0 is gone, nothing
    runs, and the system is as it was."""
    report, o = env.report, env.o
    code, error, _ = curl(env, "z-curl-final")
    deadline = time.monotonic() + 5
    while Path("/sys/class/net", o.tun_if).exists() and time.monotonic() < deadline:
        time.sleep(0.1)  # until the kernel has removed tun0
    gone = not Path("/sys/class/net", o.tun_if).exists()
    report.verdict(
        "F1",
        code == 28 and "timed out" in error.lower() and gone,
        f"at the end `curl --max-time 5 http://{o.lan_host}/` ends with exit code {code} "
        f"('{error}', expected 28) and {o.tun_if} {'does not exist' if gone else 'STILL EXISTS'}",
    )
    after = real_system()
    deadline = time.monotonic() + 5
    while after != before and time.monotonic() < deadline:
        time.sleep(0.2)  # NetworkManager takes a moment to forget the device
        after = real_system()
    changed = [key for key in before if before[key] != after[key]]
    (env.raw / "system-before.txt").write_text("".join(f"$ {k}\n{v}\n" for k, v in before.items()))
    (env.raw / "system-after.txt").write_text("".join(f"$ {k}\n{v}\n" for k, v in after.items()))
    report.verdict(
        "F2",
        not changed,
        "this VM is as it was (ip -br link, ip -4 -br addr, ip route, ip -4 rule, ip_forward, "
        "nft list ruleset and NetworkManager's connection list; raw/system-before.txt and "
        "raw/system-after.txt)"
        if not changed
        else f"THE SYSTEM CHANGED: {changed}",
    )
    alive = [child.name for child in env.children if child.alive]
    mine = {child.pid for child in env.children}
    new = leftovers(("busvpn", "tcpdump", "iperf3")) - env.facts["processes_before"] - mine
    report.verdict(
        "F3",
        not alive and not new,
        f"nothing is left running ({len(env.children)} programs were started by this script)"
        if not alive and not new
        else f"STILL RUNNING: {alive} {sorted(new)}",
    )


KEY_PATTERNS = (b"PRIVATE KEY-----", b"CLIENT_RANDOM", b"TRAFFIC_SECRET", b"EXPORTER_SECRET")


def key_material(files: dict[str, bytes]) -> list[str]:
    """What in these files looks like a key log or a key: a name, or one of the patterns."""
    problems = []
    for name, body in files.items():
        if "keylog" in name.lower() or "session-keys" in name:
            problems.append(f"{name}: named like a key log")
        problems += [f"{name}: contains {p.decode()}" for p in KEY_PATTERNS if p in body]
    return problems


def make_tar(env: Env, label: str) -> Path:
    """One tar of everything in out/ (never the secret directory), in the directory where the
    script was started, readable by the user who ran sudo."""
    name = f"t23-client-{socket.gethostname()}-{label}"
    target = Path(env.o.out_dir) / f"{name}.tar"
    old = os.umask(0o077)
    try:
        with tarfile.open(target, "w") as archive:
            for path in sorted(env.out.rglob("*")):
                archive.add(path, arcname=f"{name}/{path.relative_to(env.out)}", recursive=False)
    finally:
        os.umask(old)
    uid, gid = os.environ.get("SUDO_UID"), os.environ.get("SUDO_GID")
    if uid and gid:
        os.chown(target, int(uid), int(gid))
    return target


def files_of(directory: Path) -> dict[str, bytes]:
    return {
        str(path.relative_to(directory)): path.read_bytes()
        for path in sorted(directory.rglob("*"))
        if path.is_file()
    }


def tar_files(path: Path) -> dict[str, bytes]:
    found = {}
    with tarfile.open(path) as archive:
        for member in archive:
            data = archive.extractfile(member) if member.isfile() else None
            if data:
                found[member.name] = data.read()
    return found


# ---- the run -------------------------------------------------------------------------------------


def interrupt(signum: int, frame: FrameType | None) -> None:
    """The first signal ends the run through its `finally`. From then on all three are ignored: a
    second one (Ctrl+C twice, `timeout` after `kill`) must not stop the cleanup half way and leave
    the key log behind."""
    for number in SIGNALS:
        signal.signal(number, signal.SIG_IGN)
    raise Interrupted


def parse_args(argv: list[str]) -> argparse.Namespace:
    p = argparse.ArgumentParser(
        description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter
    )
    add = p.add_argument
    add("--server", default="192.168.56.10", help="the server VM's address (default %(default)s)")
    add("--wan-if", default="enp0s8", help="interface towards the server (default %(default)s)")
    add("--tun-if", default="tun0", help="the tunnel device (default %(default)s)")
    add("--lan-host", default="10.10.20.2", help="the host behind the server (default %(default)s)")
    add("--busvpn", default="/opt/busvpn/venv/bin/busvpn", help="installed client (%(default)s)")
    add("--config", default="/etc/busvpn/client.toml", help="its configuration (%(default)s)")
    add("--page-text", default="BUS VPN: private LAN", help="text of the page of the LAN host")
    add("--unit-dirs", default=SYSTEMD_DIRS, help="where a server unit would be; refuse if found")
    add("--scp-to", default="beton@192.168.56.10:", help="where the tar is sent (%(default)s)")
    add("--out-dir", default=os.getcwd(), help="where the tar is written (default: here)")
    add(
        "--check-only",
        action="store_true",
        help="preflight only: print what it found, change nothing",
    )
    add("--quick", action="store_true", help="a short run; its numbers are no evidence")
    add(
        "--break",
        dest="break_",
        choices=sorted(BREAKS),
        metavar="NAME",
        help="damage the run on purpose, one of: " + "; ".join(BREAKS),
    )
    return p.parse_args(argv)


def first_line(*command: str) -> str:
    done = subprocess.run(command, capture_output=True, text=True, timeout=10)
    return (done.stdout or done.stderr).splitlines()[0].strip().rstrip(".")


def header(env: Env) -> None:
    report, o = env.report, env.o
    me = Path(__file__).resolve()
    meminfo = Path("/proc/meminfo").read_text().splitlines()[0].split(":")[1].strip()
    cpuinfo = Path("/proc/cpuinfo").read_text().splitlines()
    model = next((x.split(":", 1)[1].strip() for x in cpuinfo if x.startswith("model name")), "?")
    congestion = Path("/proc/sys/net/ipv4/tcp_congestion_control").read_text().strip()
    report.say(f"T23 client side, {socket.gethostname()}. {LABEL}")
    report.say(f"date    {datetime.now().astimezone().isoformat(timespec='seconds')}")
    report.say(f"script  {me.name}, sha256 {hashlib.sha256(me.read_bytes()).hexdigest()[:16]}")
    report.say(f"command {shlex.join(sys.argv)}  (as root, {'quick' if o.quick else 'full'} plan)")
    report.say(
        f"tools   {first_line('tshark', '--version')}; {first_line('tcpdump', '--version')}; "
        f"{first_line('iperf3', '--version')}; {first_line('curl', '--version')}; "
        f"{ssl.OPENSSL_VERSION}; Python {platform.python_version()}; kernel {platform.release()}"
    )
    report.say(
        f"host    {os.cpu_count()} CPUs ({model}), {meminfo} memory, load average "
        f"{os.getloadavg()[0]:.2f} at the start, tcp_congestion_control {congestion}"
    )
    report.say(
        f"setup   server {o.server}; this VM {env.facts['wan_ip']} on {o.wan_if}; LAN host "
        f"{o.lan_host}; client {o.busvpn} with {o.config}"
    )
    report.say(f"plan    {env.plan}")
    if o.break_:
        report.say(f"DAMAGED ON PURPOSE (--break {o.break_}): {BREAKS[o.break_]}")
    report.say()


def run_all(env: Env) -> None:
    """Every phase in order. An exception ends the run; `main` reports it."""
    report, o = env.report, env.o
    facts = env.facts
    report.verdict(
        "P1",
        True,
        f"preconditions: not the server VM, no other client, {o.busvpn} and the tools are "
        f"there, {o.wan_if} has {facts['wan_ip']} and reaches {o.server}, {o.tun_if} is free; "
        f"SSH sessions on this VM from {facts['ssh_peers'] or 'nobody'}",
    )
    report.say()
    env.say("control before the start")
    control_before(env)
    plain = phase_a(env)
    judge_phase_a(env, plain)
    delete_keylog(env)
    report.say()
    series_setup(env)
    judge_setup(env)
    series_figures(env)
    report.say()
    if env.client:
        client, env.client = env.client, None
        client.stop()
        env.client = client  # kept for judge_end
    judge_end(env)
    env.client = None


def cleanup(env: Env) -> None:
    """Whatever still runs ends, and the key log goes, whatever happened."""
    for child in reversed(env.children):
        if child.alive:
            try:
                child.stop(signal.SIGINT, 10)
            except (RuntimeError, OSError):
                pass
    for child in env.children:
        child.kill()  # one that ignored the signal
    if env.keylog is not None:
        env.keylog.unlink(missing_ok=True)
    shutil.rmtree(env.secret, ignore_errors=True)


def finish(env: Env, before: dict[str, str], broke: bool, started: float, label: str) -> int:
    """The checks that need everything to have ended, the files, the tar. Returns the exit code."""
    report, o = env.report, env.o
    final_checks(env, before)
    if not broke:
        judge_figures(env)
    figures = bool(env.starts and env.iperf)
    (env.out / "summary.md").write_text(summary_text(env) if figures else "no figures\n")
    (env.out / "commands.txt").write_text("\n".join(env.commands) + "\n")
    results = {
        "label": LABEL,
        "started": label,
        "plan": asdict(env.plan),
        "quick": o.quick,
        "server": o.server,
        "wan_if": o.wan_if,
        "lan_host": o.lan_host,
        "break": o.break_,
        "preflight_pings": 2,  # to the server, before anything else (see preflight)
        "marker_pings": PINGS,
        "starts": [asdict(s) for s in env.starts],
        "runs": [asdict(r) for r in env.iperf],
        "pings": [asdict(p) for p in env.pings],
    }
    (env.out / "results.json").write_text(json.dumps(results, indent=1))
    problems = key_material(files_of(env.out))
    report.verdict(
        "K2",
        not problems,
        f"the results hold no key log and no key material (searched {len(files_of(env.out))} "
        f"files for the markers of a private key and of a TLS key log)"
        if not problems
        else f"KEY MATERIAL IN THE RESULTS: {problems}",
    )
    bad = [ident for ident, ok in report.results if not ok]
    seconds = time.monotonic() - started
    report.say()
    if broke:
        report.say(f"RESULT: ERROR after {seconds:.0f} s: the run broke ({len(bad)} checks failed)")
    elif bad:
        report.say(
            f"RESULT: FAIL, {len(bad)} of {len(report.results)} checks failed: "
            f"{', '.join(bad)} ({seconds:.0f} s)"
        )
    else:
        report.say(
            f"RESULT: PASS, {len(report.results)} of {len(report.results)} checks ({seconds:.0f} s)"
        )
    report.close()
    if problems:
        return 2
    tar = make_tar(env, label)
    after = key_material(tar_files(tar))  # the file that leaves this VM is searched too
    if after:
        tar.unlink()
        print(f"ERROR  the tar held key material and was deleted: {after}", file=sys.stderr)
        return 2
    print()
    print(f"results: {tar} ({tar.stat().st_size / 1e6:.1f} MB: text results and pcaps, no key)")
    print("send it to the server VM:")
    print(f"    scp {shlex.quote(str(tar))} {o.scp_to}")
    print("then delete it and this script here:")
    print(f"    rm {shlex.quote(str(tar))} {shlex.quote(str(Path(__file__).resolve()))}")
    return 2 if broke else 1 if bad else 0


def main() -> int:
    o = parse_args(sys.argv[1:])
    try:
        facts = preflight(o)
    except Refused as exc:
        print(f"REFUSED: {exc}", file=sys.stderr)
        return 2
    if o.check_only:
        print(json.dumps(facts, indent=2))
        print("preflight: every precondition is met; nothing was changed")
        return 0

    for number in SIGNALS:  # before anything that has to be cleaned up exists
        signal.signal(number, interrupt)
    stale = sorted(Path(tempfile.gettempdir()).glob("t23-*"))
    tmp = Path(tempfile.mkdtemp(prefix="t23-"))  # mode 0700
    out, secret = tmp / "out", tmp / "secret"
    for sub in (out, out / "raw", out / "pcaps", secret):
        sub.mkdir(mode=0o700, exist_ok=True)
    label = datetime.now().strftime("%Y%m%d-%H%M%S")
    env = Env(
        o,
        QUICK if o.quick else FULL,
        Report(out),
        tmp,
        out,
        out / "raw",
        out / "pcaps",
        secret,
        facts,
    )
    env.facts["processes_before"] = leftovers(("busvpn", "tcpdump", "iperf3"))
    before = real_system()
    started = time.monotonic()
    broke = False
    code = 2
    try:
        try:
            header(env)
            if stale:
                env.report.say(f"WARNING  left by a killed run, delete them (a key log?): {stale}")
            run_all(env)
        except (Exception, Interrupted) as exc:
            broke = True
            env.report.say(
                f"ERROR  the run broke, what follows is not proven: {type(exc).__name__}: {exc}"
            )
        finally:
            cleanup(env)
        code = finish(env, before, broke, started, label)
    except (Exception, Interrupted) as exc:
        print(f"ERROR  the end of the run broke: {type(exc).__name__}: {exc}", file=sys.stderr)
    finally:
        cleanup(env)
        shutil.rmtree(tmp, ignore_errors=True)
    print(f"the temporary directory is deleted: {not tmp.exists()}")
    return code


if __name__ == "__main__":
    sys.exit(main())
