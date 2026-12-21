#!/usr/bin/env python3
"""D36: do shorter queues in front of the WAN shorten the round trip inside the tunnel under loss?

    .venv/bin/python -B evidence/2026-12-21-d36-queues/d36.py --label NAME      # the full run
    .venv/bin/python -B evidence/2026-12-21-d36-queues/d36.py --quick   # no evidence
    .venv/bin/python -B evidence/2026-12-21-d36-queues/d36.py --summarize runs/NAME

The question is in docs/DECISIONS.md (D36). Two knobs, both set from outside, no product code
changes:

  A  the length of the queue of tun0 (txqueuelen), set with `ip link set ... txqueuelen N` in the
     client's and the server's namespace after the programs are connected;
  B  TCP_NOTSENT_LOWAT on the outer TCP socket only. It is set by a copy of src/ that carries
     patch.diff (one setsockopt in Link.__init__, on when an environment variable is set). The
     namespace-wide sysctl would also hit iperf3's own sockets, so it is not used.

Configurations (CONFIGS): 0 is the control with the defaults, A64, B32k and A64+B32k are the
candidates, L5000 is a deliberately long queue (it must not make things better). The series are the
same as in T20 (evidence/2026-12-21-t20-performance), the code of its measure() is used as it is:

  plain     no netem, 10 s, tunnel only                 (the throughput series of T20)
  loss1     10 ms each way, 1 % loss, 40 s, tunnel      (and the baseline, no tunnel, a few runs)
  loss0     10 ms each way, 0 % loss, 40 s, tunnel
  sampled   a last round of loss1 with the client's namespace read once a second

The configurations are interleaved round robin within a series, in a rotating order. Every run
starts a fresh server and a fresh client, because the environment variable of knob B is read when a
connection is made. Before each run the knobs are read back from the kernel, after it again; a run
in which a knob is not as configured is a FAIL (K1, K2) and is left out of the tables.

Checks: L1, C0, R1 to R6 as in T20, P1 (txqueuelen changes the length of the queue of a running
device, shown with a tun device that nobody reads), K1, K2, K3 (the programs run the patched copy
and nothing else of src/ differs), E1 (the limit of knob B is seen in `ss`), X1 (the long queue is
not better than the default), C1 to C4. Exit code 0: every check passed, 1: a check failed, 2: the
run broke.
"""

from __future__ import annotations

import argparse
import dataclasses
import json
import os
import re
import shutil
import signal
import statistics
import subprocess
import sys
import tempfile
import threading
import time
from collections.abc import Sequence
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path
from typing import Any

HERE = Path(__file__).resolve().parent
T20 = HERE.parent / "2026-12-21-t20-performance"
sys.path.insert(0, str(T20))

import performance as p  # noqa: E402  (the code of T20, used as it is)
import pytest  # noqa: E402
from integration.harness import SESSION_ENDED, wait_until  # noqa: E402
from performance import Env, Lab, Report, remove_lab, sudo_lab  # noqa: E402
from summarize import median, table, triple  # noqa: E402

ROOT = p.ROOT
PORT = p.PORT
LOWAT_ENV = "BUSVPN_D36_NOTSENT_LOWAT"
RECORD = 16384  # one TLS record: what the program offers to the socket in one send()
INNER_PORT = p.IPERF_PORT
UNITS = ("busvpn-server.service", "busvpn-lan.service")


@dataclass(frozen=True)
class Config:
    name: str
    role: str
    txq: int | None = None  # txqueuelen of the client's tun0; None: leave the default
    txq_server: bool = (
        False  # the same value on the server's tun0 too (only the data goes through the client's)
    )
    lowat: int | None = None  # TCP_NOTSENT_LOWAT of the outer socket in bytes; None: not set


CONFIGS = {
    c.name: c
    for c in (
        Config("0", "control, the defaults"),
        Config("A64", "A: tun queue of 64 packets", txq=64),
        Config("B32k", "B: not-sent limit of 32 KiB", lowat=32768),
        Config("A64+B32k", "A and B together", txq=64, lowat=32768),
        Config("L5000", "negative control, a long tun queue of 5000 packets", txq=5000),
        # Sensitivity points, only for a run that asks for them with --configs.
        Config("A16", "A: tun queue of 16 packets", txq=16),
        Config("A256", "A: tun queue of 256 packets", txq=256),
        Config("B128k", "B: not-sent limit of 128 KiB", lowat=131072),
        Config("A16+B32k", "A and B together, shorter queue", txq=16, lowat=32768),
        Config("A256+B32k", "A and B together, longer queue", txq=256, lowat=32768),
        Config(
            "A64both",
            "A: tun queue of 64 packets on the client and the server",
            txq=64,
            txq_server=True,
        ),
    )
}
DEFAULT_CONFIGS = ("0", "A64", "B32k", "A64+B32k", "A256+B32k", "L5000")


@dataclass(frozen=True)
class Plan:
    plain_runs: int = 5
    plain_seconds: int = 10
    loss_runs: int = 5
    zero_runs: int = 3
    loss_seconds: int = 40
    baseline_runs: int = 3
    sampled: bool = True

    def as_p20(self) -> p.Plan:
        return p.Plan(
            runs=1,
            seconds=self.plain_seconds,
            pings=0,
            load_pings=0,
            setup_runs=0,
            loss_seconds=self.loss_seconds,
            cipher_seconds=0,
        )


FULL = Plan()
QUICK = Plan(
    plain_runs=1, plain_seconds=3, loss_runs=1, zero_runs=1, loss_seconds=5, baseline_runs=1
)


# ---- the lab with the knobs ----------------------------------------------------------------------


class KnobLab(Lab):
    """The lab of the harness, with the environment of the busvpn programs under our control: the
    copy of src/ (PYTHONPATH) and, for knob B, the variable that the patch reads. sudo drops the
    environment of this process, so it has to go on the command line, as ROOT_ENV does."""

    extra_env: tuple[str, ...] = ()

    def _busvpn(
        self, role: str, values: Any, args: Sequence[str], verbose: bool = False
    ) -> list[str]:
        argv = super()._busvpn(role, values, args, verbose)
        at = next(
            i for i, a in enumerate(argv) if a.endswith("/busvpn")
        )  # the program, after ROOT_ENV
        return [*argv[:at], *self.extra_env, *argv[at:]]


def make_copy(private: Path, report: Report) -> Path:
    """A copy of src/ with patch.diff applied, in the private directory. Returns the copy's src."""
    copy = private / "copy"
    shutil.copytree(
        ROOT / "src", copy / "src", ignore=shutil.ignore_patterns("__pycache__", "*.pyc")
    )
    done = subprocess.run(
        ["patch", "-p1", "-d", str(copy), "-i", str(HERE / "patch.diff")],
        capture_output=True,
        text=True,
        timeout=30,
        stdin=subprocess.DEVNULL,
    )
    if done.returncode != 0:
        raise RuntimeError(f"patch.diff does not apply to src/: {done.stdout}{done.stderr}")
    report.say(f"  patched copy of src/ in {copy}: {done.stdout.strip()}")
    return copy / "src"


def copy_differs_only_by_patch(copy_src: Path) -> str:
    """K3, first half: `diff -ru src copy/src` shows exactly the lines of patch.diff, nothing more
    and nothing less. "" if so, else what is different."""
    done = subprocess.run(
        ["diff", "-ru", str(ROOT / "src"), str(copy_src)],
        capture_output=True,
        text=True,
        timeout=30,
        stdin=subprocess.DEVNULL,
    )

    def lines(text: str, sign: str) -> list[str]:
        return [
            line[1:]
            for line in text.splitlines()
            if line.startswith(sign) and not line.startswith(sign * 3)
        ]

    patch = (HERE / "patch.diff").read_text()
    problems = []
    if lines(done.stdout, "+") != lines(patch, "+"):
        problems.append("the added lines differ from patch.diff")
    if lines(done.stdout, "-") != lines(patch, "-") or lines(patch, "-"):
        problems.append("lines of src/ were removed or changed")
    files = re.findall(r"^diff -ru \S+ (\S+)$", done.stdout, re.MULTILINE)
    if [Path(f).relative_to(copy_src).as_posix() for f in files] != ["busvpn/link.py"]:
        problems.append(f"the files that differ are {files}")
    return "; ".join(problems)


# ---- reading the knobs back from the kernel ------------------------------------------------------

# Runs as root in a namespace. Takes the sockets of a process with pidfd_getfd(2) and asks the
# kernel for TCP_NOTSENT_LOWAT of the one that talks to the server port. Nothing in the process
# under test is involved, so this also proves that a socket has no limit (0).
READ_LOWAT = r"""
import ctypes, json, os, socket, sys
libc = ctypes.CDLL(None, use_errno=True)
pid, port = int(sys.argv[1]), int(sys.argv[2])
pidfd = os.pidfd_open(pid)
found, errors = [], []
for name in os.listdir(f"/proc/{pid}/fd"):
    if not os.readlink(f"/proc/{pid}/fd/{name}").startswith("socket:"):
        continue
    fd = libc.syscall(438, pidfd, int(name), 0)  # pidfd_getfd
    if fd < 0:
        errors.append(os.strerror(ctypes.get_errno()))
        continue
    s = socket.socket(fileno=fd)
    try:
        if s.family != socket.AF_INET or s.type != socket.SOCK_STREAM:
            continue
        try:
            peer = s.getpeername()
        except OSError:
            continue  # the listening socket of the server
        if port in (peer[1], s.getsockname()[1]):
            found.append(s.getsockopt(socket.IPPROTO_TCP, socket.TCP_NOTSENT_LOWAT))
    finally:
        s.close()
print(json.dumps({"lowat": found, "errors": errors}))
"""

# Runs as root in the client's namespace: a tun device that nobody reads, a burst of packets into
# it, and then the packets are counted that it was holding. That is the length of the queue.
PROBE_TUN = r"""
import fcntl, json, os, socket, struct, subprocess, sys, time
NAME, BURST = "d36q", 6000
def ip(*args):
    return subprocess.run(["ip", *args], capture_output=True, text=True, check=True).stdout
fd = os.open("/dev/net/tun", os.O_RDWR | os.O_NONBLOCK)
fcntl.ioctl(fd, 0x400454CA, struct.pack("16sH", NAME.encode(), 0x0001 | 0x1000))  # TUNSETIFF
with open(f"/proc/sys/net/ipv6/conf/{NAME}/disable_ipv6", "w") as f:  # no packets of its own
    f.write("1")
ip("addr", "add", "10.99.0.1/24", "dev", NAME)
ip("link", "set", "dev", NAME, "up")
def read():
    d = json.loads(ip("-d", "-s", "-j", "link", "show", "dev", NAME))[0]
    return d["txqlen"], d["stats64"]["tx"]["dropped"], d["stats64"]["tx"]["packets"]
udp = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
steps = []
for want in json.loads(sys.argv[1]):  # None: the device as the kernel made it
    if want is not None:
        ip("link", "set", "dev", NAME, "txqueuelen", str(want))
    qlen, dropped0, packets0 = read()
    refused = 0
    for _ in range(BURST):
        try:
            udp.sendto(b"x" * 100, ("10.99.0.2", 9))
        except OSError:
            refused += 1  # ENOBUFS: the device said no
    time.sleep(0.2)
    held = 0
    while True:  # empty it; what comes out is what the queue was holding
        try:
            os.read(fd, 65535)
            held += 1
        except BlockingIOError:
            break
    _, dropped1, packets1 = read()
    steps.append({"set": want, "txqlen": qlen, "sent": BURST, "held": held,
                  "tx_dropped": dropped1 - dropped0, "sendto_refused": refused})
print(json.dumps(steps))
"""


def link_info(env: Env, node: str) -> dict[str, int]:
    """txqueuelen and the drops of tun0 in a node, from the kernel (`ip -d -s -j`)."""
    shown = json.loads(
        env.lab.run(node, "ip", "-d", "-s", "-j", "link", "show", "dev", "tun0").stdout
    )
    return {
        "txqlen": int(shown[0]["txqlen"]),
        "tx_dropped": shown[0]["stats64"]["tx"]["dropped"],
        "tx_packets": shown[0]["stats64"]["tx"]["packets"],
    }


def lowat_of(env: Env, node: str, program: p.Program) -> int | None:
    """TCP_NOTSENT_LOWAT of the program's connection to the server port as the kernel has it; None
    if no such socket was found (a FAIL for the check, not a 0)."""
    out = env.lab.run(
        node, sys.executable, "-B", "-c", READ_LOWAT, str(program.pid), str(PORT), timeout=30
    ).stdout
    data = json.loads(out)
    return data["lowat"][0] if len(data["lowat"]) == 1 else None


def read_knobs(env: Env) -> dict[str, dict[str, int | None]]:
    assert env.client is not None and env.server is not None
    return {
        "client": {**link_info(env, "client"), "lowat": lowat_of(env, "client", env.client)},
        "server": {**link_info(env, "server"), "lowat": lowat_of(env, "server", env.server)},
    }


def knob_problems(
    cfg: Config, default_txq: int, before: dict[str, Any], after: dict[str, Any]
) -> tuple[str, str]:
    """(K1, K2): what is not as configured, "" if all is. K1 is the length of the queue of tun0
    in both namespaces, K2 the not-sent limit of the outer socket in both programs."""
    want_txq = {
        "client": cfg.txq or default_txq,
        "server": (cfg.txq if cfg.txq_server else None) or default_txq,
    }
    want_lowat = cfg.lowat or 0
    k1, k2 = [], []
    for when, knobs in (("before", before), ("after", after)):
        for node in ("client", "server"):
            if knobs[node]["txqlen"] != want_txq[node]:
                k1.append(
                    f"txqueuelen of tun0 in {node} {when} is {knobs[node]['txqlen']}, "
                    f"not {want_txq[node]}"
                )
            if knobs[node]["lowat"] != want_lowat:
                got = knobs[node]["lowat"]
                k2.append(f"TCP_NOTSENT_LOWAT in {node} {when} is {got}, not {want_lowat}")
    return "; ".join(k1), "; ".join(k2)


# ---- a pair of programs for one run --------------------------------------------------------------


def pair_up(env: Env, lab: KnobLab, cfg: Config, copy_src: Path) -> None:
    """A fresh server and a fresh client with the configuration, then knob A on the client's tun0
    (and the server's, if the configuration says so)."""
    lab.extra_env = (
        f"PYTHONPATH={copy_src}",
        *([f"{LOWAT_ENV}={cfg.lowat}"] if cfg.lowat else []),
    )
    env.server = lab.server()
    env.client = lab.client()
    if cfg.txq:
        for node in ("client", "server") if cfg.txq_server else ("client",):
            lab.run(node, "ip", "link", "set", "dev", "tun0", "txqueuelen", str(cfg.txq))


def pair_down(env: Env) -> None:
    """Ctrl+C of the client, wait until the server has seen the end of that session, then Ctrl+C of
    the server. Both must end with 0."""
    client, env.client = env.client, None
    server, env.server = env.server, None
    assert client is not None and server is not None
    code = client.stop()
    if code != 0:
        raise RuntimeError(client.failure_text(f"the client ended with {code}, not 0"))
    wait_until(
        "the server to end the session", lambda: re.search(SESSION_ENDED, server.log), timeout=15
    )
    code = server.stop()
    if code != 0:
        raise RuntimeError(server.failure_text(f"the server ended with {code}, not 0"))


# ---- the sampler: where does the data wait? ------------------------------------------------------


def parse_ss(text: str) -> dict[str, float]:
    """The client's connection to the VPN port from `ss -tinmH` (the socket line, then its
    details). A copy of drops.parse_ss that also reads the send buffer (tb) of skmem."""
    lines = text.strip().splitlines()
    if len(lines) != 2:
        raise RuntimeError(f"expected one connection to port {PORT}, ss printed:\n{text}")

    def number(name: str) -> float:
        found = re.search(rf"\b{name}:(\d+)", lines[1])
        return float(found[1]) if found else 0.0

    rtt = re.search(r"\brtt:([\d.]+)/", lines[1])
    sndbuf = re.search(r"\btb(\d+)", lines[1])
    return {
        "send_q": float(
            lines[0].split()[1]
        ),  # written and not yet acknowledged: not sent + in flight
        "notsent": number("notsent"),  # written and not yet sent once
        "unacked": number("unacked"),
        "cwnd": number("cwnd"),
        "rto_ms": number("rto"),
        "rtt_ms": float(rtt[1]) if rtt else 0.0,
        "sndbuf": float(sndbuf[1]) if sndbuf else 0.0,
    }


def one_sample(env: Env) -> dict[str, float]:
    lab = env.lab
    client = lab.run(
        "client", "ss", "-tinmH", "state", "established", f"( dport = :{PORT} )"
    ).stdout
    server = lab.run("server", "ss", "-tinH", "state", "established", f"( sport = :{PORT} )").stdout
    qdisc = json.loads(lab.run("client", "tc", "-s", "-j", "qdisc", "show", "dev", "tun0").stdout)
    root = next(q for q in qdisc if q.get("root"))
    link = json.loads(lab.run("client", "ip", "-s", "-j", "link", "show", "dev", "tun0").stdout)
    lines = server.strip().splitlines()
    if not lines:
        raise RuntimeError("no connection to the VPN port at the server")
    return {
        **parse_ss(client),
        "server_recv_q": float(lines[0].split()[0]),
        "tun0_qdisc_packets": float(root.get("qlen", 0)),
        "tun0_tx_dropped": float(link[0]["stats64"]["tx"]["dropped"]),
    }


class Sampler:
    """Reads the client's and the server's namespace once a second in a thread while `measure`
    waits for iperf3."""

    def __init__(self, env: Env) -> None:
        self.env = env
        self.samples: list[dict[str, float]] = []
        self.problems: list[str] = []
        self._stop = threading.Event()
        self._thread = threading.Thread(target=self._work, daemon=True)

    def _work(self) -> None:
        started = time.monotonic()
        while not self._stop.is_set():
            try:
                self.samples.append({"t": time.monotonic() - started, **one_sample(self.env)})
            except (Exception, pytest.fail.Exception) as exc:
                self.problems.append(f"{type(exc).__name__}: {exc}")
                return
            self._stop.wait(1.0)

    def __enter__(self) -> Sampler:
        self._thread.start()
        return self

    def __exit__(self, *exc: object) -> None:
        self._stop.set()
        self._thread.join(timeout=30)

    def summary(self, rate: float) -> dict[str, Any]:
        """Median and largest of each column; `rate` in bytes per second turns the median send
        queue into seconds."""
        if self.problems or not self.samples:
            raise RuntimeError(f"the sampler stopped: {self.problems[:1] or 'no sample'}")
        out: dict[str, Any] = {"samples": len(self.samples)}
        for key in self.samples[0]:
            if key != "t":
                column = [s[key] for s in self.samples]
                out[f"{key}_median"], out[f"{key}_max"] = statistics.median(column), max(column)
        out["tx_dropped_growth"] = (
            self.samples[-1]["tun0_tx_dropped"] - self.samples[0]["tun0_tx_dropped"]
        )
        out["send_q_median_seconds"] = out["send_q_median"] / rate if rate else -1.0
        return out

    def write(self, path: Path) -> None:
        keys = ["t", *sorted(k for k in self.samples[0] if k != "t")]
        text = "\t".join(keys) + "\n"
        text += "".join("\t".join(f"{s[k]:.1f}" for k in keys) + "\n" for s in self.samples)
        path.write_text(text)


# ---- one run -------------------------------------------------------------------------------------


@dataclass
class Session:
    """What the series functions share."""

    env: Env
    lab: KnobLab
    copy_src: Path
    plan: Plan
    configs: list[Config]
    default_txq: int
    recs: list[dict[str, Any]]
    out: Path
    raw_root: Path


def save_proof(env: Env, name: str) -> None:
    """The kernel's own words about the knobs, as plain text next to the numbers: `ip -d link show`
    of tun0 in both namespaces, `ss -tinm` of the outer connection at both ends, and the two
    variables that the programs were started with (read from /proc, nothing else of their
    environment)."""
    assert env.client is not None and env.server is not None
    lab = env.lab
    text = ""
    for node, program in (("client", env.client), ("server", env.server)):
        text += f"$ ip -d link show dev tun0   (in {node})\n"
        text += lab.run(node, "ip", "-d", "link", "show", "dev", "tun0").stdout
        port = "dport" if node == "client" else "sport"
        text += f"$ ss -tinm state established '( {port} = :{PORT} )'   (in {node})\n"
        text += lab.run(node, "ss", "-tinm", "state", "established", f"( {port} = :{PORT} )").stdout
        text += (
            f"$ tr '\\0' '\\n' < /proc/{program.pid}/environ | grep -E 'PYTHONPATH|{LOWAT_ENV}'\n"
        )
        environ = lab.run(node, "cat", f"/proc/{program.pid}/environ").stdout
        text += "".join(
            line + "\n"
            for line in environ.split("\0")
            if line.startswith(("PYTHONPATH=", f"{LOWAT_ENV}="))
        )
    (env.raw / name).write_text(text)


def one_run(
    s: Session,
    cfg: Config,
    series: str,
    index: int,
    loss: float,
    *,
    sampled: bool = False,
    baseline_too: bool = False,
) -> None:
    """A fresh pair with the configuration, the knobs read back, one iperf3 run through the tunnel
    (and, if baseline_too, one on the baseline path in the same session), the knobs read again."""
    env = s.env
    # The files of T20's measure() are named by series, path, loss and index, not by configuration:
    # one directory per configuration (and one for its sampled round) keeps them apart.
    env.raw = s.raw_root / cfg.name / ("sampled" if sampled else "")
    env.raw.mkdir(parents=True, exist_ok=True)
    env.report.say(f"  [{cfg.name}] {cfg.role}")
    pair_up(env, s.lab, cfg, s.copy_src)
    try:
        for path in ("tunnel", "baseline") if baseline_too else ("tunnel",):
            before = read_knobs(env)
            if index == 1 and not sampled and path == "tunnel":
                save_proof(env, f"proof-{series}-loss{loss:g}.txt")
            sampler = Sampler(env) if sampled and path == "tunnel" else None
            try:
                if sampler:
                    with sampler:
                        run = p.measure(env, series, path, "fwd", index, loss)
                else:
                    run = p.measure(env, series, path, "fwd", index, loss)
            finally:
                after = read_knobs(env)
            k1, k2 = knob_problems(cfg, s.default_txq, before, after)
            run.checks["K1"], run.checks["K2"] = k1, k2
            for ident, text in (("K1", k1), ("K2", k2)):
                if text:
                    env.report.say(f"      problem {ident}: {text}")
            rec: dict[str, Any] = {
                "config": cfg.name,
                "role": cfg.role,
                "sampled": sampled and path == "tunnel",
                "round": index,
                "knobs_before": before,
                "knobs_after": after,
                "tx_dropped": {
                    node: after[node]["tx_dropped"] - before[node]["tx_dropped"]
                    for node in ("client", "server")
                },
                "run": dataclasses.asdict(run),
            }
            if sampler:
                raw = f"sampler-loss{loss:g}-{index:02d}.tsv"
                sampler.write(env.raw / raw)
                rec["sampler"] = sampler.summary(run.mbit * 1e6 / 8)
                rec["sampler"]["raw"] = f"{cfg.name}/sampled/{raw}"
                note = rec["sampler"]
                env.report.say(
                    f"      sampled: send queue median {note['send_q_median'] / 1e3:.0f} kB, "
                    f"largest {note['send_q_max'] / 1e3:.0f} kB; not sent largest "
                    f"{note['notsent_max'] / 1e3:.0f} kB; "
                    f"tun0 tx_dropped +{note['tx_dropped_growth']:.0f}"
                )
            cpu = (
                f"cpu client {100 * run.ticks_client / p.TICKS / run.wall:.0f} % "
                f"server {100 * run.ticks_server / p.TICKS / run.wall:.0f} %"
                if run.wall
                else ""
            )
            env.report.say(
                f"      [{cfg.name}] tx_dropped client +{rec['tx_dropped']['client']} server "
                f"+{rec['tx_dropped']['server']}; txqueuelen {after['client']['txqlen']}, "
                f"lowat {after['client']['lowat']}/{after['server']['lowat']}; {cpu}"
            )
            s.recs.append(rec)
            (s.out / "runs.json").write_text(json.dumps({"recs": s.recs}, indent=1) + "\n")
    finally:
        pair_down(env)


def rotated(configs: list[Config], round_index: int) -> list[Config]:
    """Round robin with a rotating start, so that no configuration is always first or last."""
    k = round_index % len(configs)
    return configs[k:] + configs[:k]


def series(
    s: Session, label: str, run_series: str, runs: int, loss: float, *, sampled: bool = False
) -> None:
    """`runs` rounds; in each round every configuration once. The baseline runs ride along with the
    control in the first rounds of the 1 % series."""
    s.env.report.say()
    s.env.report.say(label)
    for index in range(1, runs + 1):
        for cfg in rotated(s.configs, index - 1):
            baseline = (
                cfg.name == "0"
                and run_series == "loss"
                and loss == 1.0
                and not sampled
                and index <= s.plan.baseline_runs
            )
            one_run(s, cfg, run_series, index, loss, sampled=sampled, baseline_too=baseline)


# ---- proof of knob A on a device that nobody reads -----------------------------------------------


def probe_txqueuelen(s: Session) -> int:
    """P1. A tun device that nobody reads is filled with 6000 packets. What comes out afterwards is
    what its queue held. The settings follow each other on the one live device: the default as the
    kernel made it, then 64, 16, 500, 5000. Returns the default of the kernel."""
    env = s.env
    steps_wanted = [None, 64, 16, 500, 5000]
    done = env.lab.run(
        "client", sys.executable, "-B", "-c", PROBE_TUN, json.dumps(steps_wanted), timeout=120
    )
    steps = json.loads(done.stdout)
    (env.raw / "txqueuelen-probe.json").write_text(json.dumps(steps, indent=1) + "\n")
    env.remember(
        "txqueuelen-probe.json", "client", ["python", "-c", "PROBE_TUN", json.dumps(steps_wanted)]
    )
    env.report.say(
        "  tun device nobody reads, 6000 packets pushed in, then emptied "
        "(txqueuelen of the device, packets it held, tx_dropped):"
    )
    for step in steps:
        env.report.say(
            f"    set {step['set']!s:>5}  txqueuelen {step['txqlen']:>5}  held {step['held']:>5}  "
            f"tx_dropped {step['tx_dropped']:>5}  (sent {step['sent']})"
        )
    problems = []
    for step in steps:
        if step["held"] != step["txqlen"]:
            problems.append(
                f"set {step['set']}: held {step['held']}, txqueuelen says {step['txqlen']}"
            )
        if step["held"] + step["tx_dropped"] != step["sent"]:
            problems.append(
                f"set {step['set']}: held + dropped is {step['held'] + step['tx_dropped']}, "
                f"not {step['sent']}"
            )
        if step["set"] is not None and step["txqlen"] != step["set"]:
            problems.append(f"set {step['set']}: the device says {step['txqlen']}")
    env.report.verdict(
        "P1",
        not problems,
        "the length of the queue of a live tun device follows `ip link set txqueuelen`: "
        + ", ".join(
            f"{st['set'] if st['set'] is not None else 'default'} -> held {st['held']}"
            for st in steps
        )
        if not problems
        else "; ".join(problems),
    )
    return int(steps[0]["txqlen"])


# ---- the checks over all runs and the tables -----------------------------------------------------


def runs_of(recs: list[dict[str, Any]], **want: Any) -> list[dict[str, Any]]:
    """The recs whose run (and rec) fields equal `want`; good() tells which of them count."""
    found = []
    for rec in recs:
        run = rec["run"]
        merged = {**run, **{k: v for k, v in rec.items() if k != "run"}}
        if all(merged.get(k) == v for k, v in want.items()):
            found.append(rec)
    return found


def good(rec: dict[str, Any]) -> bool:
    return not rec["run"]["error"] and not any(rec["run"]["checks"].values())


def values(recs: list[dict[str, Any]], key: str) -> list[float]:
    return [rec["run"][key] for rec in recs if good(rec)]


def cpu(recs: list[dict[str, Any]], which: str) -> list[float]:
    ticks = float(os.sysconf("SC_CLK_TCK"))
    return [
        100 * rec["run"][f"ticks_{which}"] / ticks / rec["run"]["wall"] for rec in recs if good(rec)
    ]


def share(recs: list[dict[str, Any]], device: str) -> list[float]:
    return [
        100
        * rec["run"]["netem"][f"{device}_drops"]
        / max(1, rec["run"]["netem"][f"{device}_packets"] + rec["run"]["netem"][f"{device}_drops"])
        for rec in recs
        if good(rec) and rec["run"]["netem"]
    ]


def lower(first: list[float], second: list[float]) -> bool:
    """The ranges are apart and `first` is below `second`: every value of first is below every
    value of second."""
    return bool(first and second) and max(first) < min(second)


def verdicts(env: Env, recs: list[dict[str, Any]], configs: list[Config], plan: Plan) -> None:
    report = env.report
    runs = [rec["run"] for rec in recs]

    def result(ident: str, ok_text: str, only: list[dict[str, Any]] | None = None) -> None:
        chosen = [r for r in (only if only is not None else runs) if ident in r["checks"]]
        bad = [
            f"{r['series']} {r['path']} loss {r['loss']:g} #{r['index']}: {r['checks'][ident]}"
            for r in chosen
            if r["checks"][ident]
        ]
        if not chosen:
            report.verdict(ident, False, "the check never ran, so it proves nothing")
        elif bad:
            shown = " | ".join(bad[:4]) + (" | ..." if len(bad) > 4 else "")
            report.verdict(ident, False, f"{len(bad)} of {len(chosen)} failed: {shown}")
        else:
            report.verdict(ident, True, ok_text.replace("#n", str(len(chosen))))

    result(
        "R1",
        "every tunnel run went through the tunnel (#n runs): tun0 and the connection to port "
        f"{PORT} carried at least the iperf3 payload",
    )
    result("R2", "every baseline run stayed out of the tunnel (#n runs): tun0 did not move")
    result(
        "R3",
        "the loss took effect in every loss run (#n runs): each netem qdisc dropped within its "
        "band, none dropped at 0 %",
    )
    result("R4", "no run failed silently: every iperf3 run gave a result (#n runs)")
    result("R5", "the CPU time belongs to the programs (#n runs of the plain series)")
    quiet = [r["quiet"] for r in runs]
    result("R6", f"the VM was quiet before every run (#n runs, at most {max(quiet):.1%} busy)")
    result(
        "K1",
        "txqueuelen of tun0 in both namespaces was as configured before and after every run "
        "(#n runs)",
    )
    result(
        "K2",
        "TCP_NOTSENT_LOWAT of both outer sockets, read from the kernel, was as configured "
        "before and after every run (#n runs)",
    )

    # E1: the limit of knob B is seen in the kernel's own counters, and the control is above it.
    sampled = [rec for rec in recs if rec.get("sampler")]
    limits = sorted(
        {CONFIGS[rec["config"]].lowat for rec in sampled if CONFIGS[rec["config"]].lowat}
    )
    problems = []
    for rec in sampled:
        lowat = CONFIGS[rec["config"]].lowat
        if lowat and rec["sampler"]["notsent_max"] > lowat + RECORD:
            problems.append(
                f"{rec['config']} #{rec['round']}: not sent reached "
                f"{rec['sampler']['notsent_max']:.0f} bytes, the limit is {lowat} "
                f"(+ one record of {RECORD})"
            )
    control = [rec["sampler"]["notsent_max"] for rec in sampled if rec["config"] == "0"]
    if not limits or not control:
        problems.append("no sampled run with the limit, or none of the control")
    elif max(control) <= max(limits) + RECORD:
        problems.append(
            f"the control did not exceed the limit either (largest not sent {max(control):.0f} "
            "bytes), so the test cannot see the effect"
        )
    report.verdict(
        "E1",
        not problems,
        "ss shows the limit of knob B: not sent stayed at or below the limit plus one record in "
        f"every sampled run with it ({len(sampled)} sampled runs), and the control reached "
        f"{max(control):.0f} bytes"
        if not problems
        else "; ".join(problems),
    )

    # X1: the negative control. A tun queue of 5000 must not shorten the round trip.
    if "L5000" in {c.name for c in configs}:
        ref = values(
            runs_of(recs, config="0", series="loss", loss=1.0, path="tunnel", sampled=False),
            "rtt_mean_ms",
        )
        long_ = values(
            runs_of(recs, config="L5000", series="loss", loss=1.0, path="tunnel", sampled=False),
            "rtt_mean_ms",
        )
        better = lower(long_, ref)
        report.verdict(
            "X1",
            not better and bool(long_ and ref),
            f"the long queue (txqueuelen 5000) is not better than the default at 1 % loss: inner "
            f"mean round trip {triple(long_, 0)} ms against {triple(ref, 0)} ms"
            if not better
            else "the long queue gave a LOWER round trip than the default in every run, "
            f"{triple(long_, 0)} ms against {triple(ref, 0)} ms: the method sees effects that "
            "are not there",
        )
    else:
        report.say("NOTE  X1  not run: the configuration L5000 is not in this run")
    report.say()


def compare(mine: list[float], ref: list[float], digits: int) -> str:
    """ "median vs median of the control, and how the ranges lie": the form of the D36 table."""
    if not mine or not ref:
        return "-"
    way = "lower, ranges apart" if lower(mine, ref) else "ranges overlap"
    if lower(ref, mine):
        way = "higher, ranges apart"
    return f"{median(mine):.{digits}f} vs {median(ref):.{digits}f}: {way}"


def window_rtt(folder: Path, rec: dict[str, Any], first: int, last: int) -> float | None:
    """Mean of the round trip that iperf3's own connection reported for the seconds [first, last)
    of a run, in milliseconds, from the raw JSON of that run. None: no such file."""
    run = rec["run"]
    raw = folder / "raw" / rec["config"] / ("sampled" if rec["sampled"] else "") / run["raw"]
    if not raw.exists():
        return None
    try:
        intervals = json.loads(raw.read_text()).get("intervals", [])
    except ValueError:
        return None
    rtts = [
        i["streams"][0]["rtt"] / 1000
        for i in intervals
        if first <= i["sum"]["start"] < last and i["streams"][0].get("rtt")
    ]
    return statistics.mean(rtts) if rtts else None


def summary_text(data: dict[str, Any], folder: Path | None = None) -> str:
    recs: list[dict[str, Any]] = data["recs"]
    names = [c for c in data["meta"]["configs"]]
    plan = data["meta"]["plan"]
    out = [f"# D36: queues in front of the WAN, {data['meta']['date']}", ""]
    out += [
        "Namespace lab, one VM, 2 CPUs; client, server, LAN host and iperf3 share the same CPUs. "
        "These are lab figures and not network figures.",
        "",
        f"Commit {data['meta']['commit']}, {data['meta']['tree']}. {data['meta']['mode']}",
        "",
        f"- {data['meta']['tools']}",
        f"- {data['meta']['host']}",
        f"- plan: {plan['text']}",
        "",
        "Every cell is the median of the runs with the smallest and the largest value in "
        "brackets. n is "
        "the number of runs that count (no error, no failed check). Runs of the sampled round are "
        "not in these tables (they are in the last table).",
        "",
    ]

    def named(name: str) -> str:
        return f"{name} ({CONFIGS[name].role})"

    def loss_table(title: str, loss: float, seconds: int) -> list[str]:
        rows = []
        for name in names:
            rs = runs_of(recs, config=name, series="loss", loss=loss, path="tunnel", sampled=False)
            ok = [r for r in rs if good(r)]
            drops = [r["tx_dropped"]["client"] for r in ok]
            rows.append(
                [
                    name,
                    str(len(ok)),
                    triple(values(rs, "mbit")),
                    triple(values(rs, "rtt_mean_ms"), 0),
                    triple(values(rs, "rtt_max_ms"), 0),
                    triple(values(rs, "zero_seconds"), 0),
                    triple(values(rs, "retransmits"), 0),
                    triple([r["run"]["outer"].get("retrans", 0) for r in ok], 0),
                    triple(drops, 0),
                    triple(share(rs, "c0"), 2),
                    triple(share(rs, "s0"), 2),
                    triple(cpu(rs, "client"), 0),
                    triple(cpu(rs, "server"), 0),
                ]
            )
        head = [
            "Config",
            "n",
            "Mbit/s",
            "Inner mean RTT, ms",
            "Inner largest RTT, ms",
            f"s without data (of {seconds})",
        ]
        head += [
            "Inner retrans.",
            "Outer retrans.",
            "tx_dropped client",
            "Dropped % c0",
            "Dropped % s0",
            "CPU client %",
            "CPU server %",
        ]
        return [f"## {title}", "", *table(head, rows)]

    out += loss_table(
        "1 % loss each way, 10 ms each way, 40 s, tunnel, client sends", 1.0, plan["loss_seconds"]
    )
    out += loss_table(
        "0 % loss, 10 ms each way, 40 s, tunnel, client sends", 0.0, plan["loss_seconds"]
    )

    rows = []
    for name in names:
        rs = runs_of(recs, config=name, series="throughput", path="tunnel")
        ok = [r for r in rs if good(r)]
        rows.append(
            [
                name,
                str(len(ok)),
                triple(values(rs, "mbit")),
                " ".join(f"{v:.0f}" for v in sorted(values(rs, "mbit"))),
                triple(values(rs, "retransmits"), 0),
                triple([r["tx_dropped"]["client"] for r in ok], 0),
                triple(cpu(rs, "client"), 0),
                triple(cpu(rs, "server"), 0),
            ]
        )
    out += ["## No netem, iperf3 10 s, tunnel, client sends (the throughput series of T20)", ""]
    out += table(
        [
            "Config",
            "n",
            "Mbit/s",
            "All runs, sorted",
            "Inner retrans.",
            "tx_dropped client",
            "CPU client %",
            "CPU server %",
        ],
        rows,
    )

    base = runs_of(recs, path="baseline")
    ok = [r for r in base if good(r)]
    out += ["## Baseline (no tunnel), 1 % loss, 10 ms each way, 40 s", ""]
    out += table(
        [
            "n",
            "Mbit/s",
            "Mean RTT, ms",
            "Largest RTT, ms",
            "s without data",
            "Retrans.",
            "Dropped % c0",
            "Dropped % s0",
        ],
        [
            [
                str(len(ok)),
                triple(values(base, "mbit")),
                triple(values(base, "rtt_mean_ms"), 0),
                triple(values(base, "rtt_max_ms"), 0),
                triple(values(base, "zero_seconds"), 0),
                triple(values(base, "retransmits"), 0),
                triple(share(base, "c0"), 2),
                triple(share(base, "s0"), 2),
            ]
        ],
    )

    out += [
        "## Where the data waits: the sampled runs (1 % loss, 40 s, one run per configuration)",
        "",
    ]
    rows = []
    for rec in recs:
        note = rec.get("sampler")
        if not note:
            continue
        run = rec["run"]
        rows.append(
            [
                rec["config"],
                str(rec["round"]),
                f"{run['mbit']:.1f}",
                f"{note['send_q_median'] / 1e3:.0f} / {note['send_q_max'] / 1e3:.0f}",
                f"{note['notsent_median'] / 1e3:.0f} / {note['notsent_max'] / 1e3:.0f}",
                f"{note['sndbuf_max'] / 1e3:.0f}",
                f"{note['unacked_max']:.0f}",
                f"{note['cwnd_median']:.0f}",
                f"{note['rtt_ms_median']:.0f} / {note['rtt_ms_max']:.0f}",
                f"{note['server_recv_q_median'] / 1e3:.0f} / {note['server_recv_q_max'] / 1e3:.0f}",
                f"{note['tx_dropped_growth']:.0f}",
                str(run["retransmits"]),
                f"{run['rtt_mean_ms']:.0f}",
                str(run["zero_seconds"]),
            ]
        )
    head = [
        "Config",
        "Run",
        "Mbit/s",
        "Send queue median / largest, kB",
        "Not sent median / largest, kB",
        "Send buffer largest, kB",
    ]
    head += [
        "Segments in flight, largest",
        "cwnd median",
        "Outer RTT median / largest, ms",
        "Server Recv-Q median / largest, kB",
    ]
    head += ["tun0 tx_dropped", "Inner retrans.", "Inner mean RTT, ms", "s without data"]
    out += table(head, rows)

    if folder is not None:
        out += ["## Inner round trip by phase of the 1 % runs, mean of each run's seconds, ms", ""]
        rows = []
        for name in names:
            rs = [
                r
                for r in runs_of(
                    recs, config=name, series="loss", loss=1.0, path="tunnel", sampled=False
                )
                if good(r)
            ]
            cells = []
            for first, last in ((0, 10), (10, 40)):
                found = [
                    w for w in (window_rtt(folder, r, first, last) for r in rs) if w is not None
                ]
                cells.append(triple(found, 0))
            rows.append([name, str(len(rs)), *cells])
        out += table(["Config", "n", "Seconds 0 to 10", "Seconds 10 to 40"], rows)

    out += ["## Knobs read back from the kernel (every run, before and after)", ""]
    rows = []
    for name in names:
        rs = runs_of(recs, config=name)
        seen_txq = sorted(
            {r["knobs_before"][n]["txqlen"] for r in rs for n in ("client", "server")}
            | {r["knobs_after"][n]["txqlen"] for r in rs for n in ("client", "server")}
        )
        seen_lowat = sorted(
            {
                str(r[w][n]["lowat"])
                for r in rs
                for w in ("knobs_before", "knobs_after")
                for n in ("client", "server")
            }
        )
        rows.append(
            [named(name), str(len(rs)), ", ".join(map(str, seen_txq)), ", ".join(seen_lowat)]
        )
    out += table(
        [
            "Config",
            "Runs",
            "txqueuelen of tun0 seen (client, server)",
            "TCP_NOTSENT_LOWAT seen (client, server)",
        ],
        rows,
    )

    out += ["## D36, per configuration against the control (0)", ""]
    out += [
        "Criterion: the inner round trip under loss falls clearly (the ranges are apart and "
        "lower) and the throughput without loss does not fall (the ranges overlap or it is "
        "higher). Both throughput "
        "series without loss are judged: no netem, and 0 % loss with 10 ms each way.",
        "",
    ]
    ref_rtt = values(
        runs_of(recs, config="0", series="loss", loss=1.0, path="tunnel", sampled=False),
        "rtt_mean_ms",
    )
    ref_plain = values(runs_of(recs, config="0", series="throughput", path="tunnel"), "mbit")
    ref_zero = values(
        runs_of(recs, config="0", series="loss", loss=0.0, path="tunnel", sampled=False), "mbit"
    )
    ref_loss = values(
        runs_of(recs, config="0", series="loss", loss=1.0, path="tunnel", sampled=False), "mbit"
    )
    rows = []
    for name in names:
        if name == "0":
            continue
        rtt = values(
            runs_of(recs, config=name, series="loss", loss=1.0, path="tunnel", sampled=False),
            "rtt_mean_ms",
        )
        plain = values(runs_of(recs, config=name, series="throughput", path="tunnel"), "mbit")
        zero = values(
            runs_of(recs, config=name, series="loss", loss=0.0, path="tunnel", sampled=False),
            "mbit",
        )
        lossy = values(
            runs_of(recs, config=name, series="loss", loss=1.0, path="tunnel", sampled=False),
            "mbit",
        )

        falls = lower(rtt, ref_rtt)
        holds = not lower(plain, ref_plain) and not lower(zero, ref_zero)
        rows.append(
            [
                name,
                compare(rtt, ref_rtt, 0),
                compare(lossy, ref_loss, 1),
                compare(plain, ref_plain, 0),
                compare(zero, ref_zero, 0),
                "yes" if falls else "no",
                "yes" if holds else "no",
                "ADOPT" if falls and holds else "no",
            ]
        )
    head = [
        "Config",
        "Inner mean RTT at 1 %, ms",
        "Mbit/s at 1 %",
        "Mbit/s, no netem",
        "Mbit/s, 0 % loss",
        "RTT falls clearly",
        "Throughput without loss holds",
        "Meets D36",
    ]
    out += table(head, rows)
    return "\n".join(out) + "\n"


# ---- the run -------------------------------------------------------------------------------------


def real_system() -> dict[str, str]:
    """What the run must never change: p.real_system() and the two units of T21 (stopped)."""
    state = p.real_system()
    for unit in UNITS:
        done = subprocess.run(
            ["systemctl", "is-active", unit], capture_output=True, text=True, timeout=10
        )
        state[f"systemctl is-active {unit}"] = done.stdout.strip()
    state["ip netns list (busvpn-lan)"] = (
        "busvpn-lan"
        in subprocess.run(
            ["ip", "netns", "list"], capture_output=True, text=True, timeout=10
        ).stdout
        and "present"
        or "absent"
    )
    return state


def header(report: Report, plan: Plan, quick: bool, configs: list[Config]) -> dict[str, Any]:
    changed = [
        line[3:]
        for line in p.git(
            "status",
            "--porcelain",
            "--",
            "src",
            "deploy",
            "lab",
            "scripts",
            "config",
            "tests/integration",
            "pyproject.toml",
        ).splitlines()
    ]
    script = Path(__file__).resolve().relative_to(ROOT)
    dirty = p.git("status", "--porcelain", "--", str(script.parent))
    meta = {
        "date": datetime.now().astimezone().isoformat(timespec="seconds"),
        "commit": p.git("rev-parse", "--short", "HEAD").strip(),
        "tree": ("UNCOMMITTED changes in " + ", ".join(changed) if changed else "tree clean")
        + (
            "; the evidence directory has uncommitted files"
            if dirty
            else "; evidence directory committed"
        ),
        "mode": "QUICK MODE, NOT EVIDENCE." if quick else "Full run.",
        "tools": "; ".join(
            [
                f"kernel {os.uname().release}",
                f"Python {sys.version.split()[0]}",
                p.first_line("iperf3", "--version"),
                p.first_line("ss", "-V"),
            ]
        ),
        "host": (
            f"{os.cpu_count()} CPUs ({p.proc_field('/proc/cpuinfo', 'model name')}), "
            f"{p.proc_field('/proc/meminfo', 'MemTotal')} memory, load average "
            f"{Path('/proc/loadavg').read_text().split()[0]} at the start, tcp_congestion_control "
            f"{Path('/proc/sys/net/ipv4/tcp_congestion_control').read_text().strip()}"
        ),
        "plan": (
            f"plain {plan.plain_runs} runs of {plan.plain_seconds} s; loss 1 % "
            f"{plan.loss_runs} runs and 0 % {plan.zero_runs} runs of {plan.loss_seconds} s; "
            f"baseline {plan.baseline_runs} runs; "
            f"sampled round {'yes' if plan.sampled else 'no'}; configurations "
            f"{', '.join(c.name for c in configs)}"
        ),
        "configs": [c.name for c in configs],
    }
    meta["plan"] = {**dataclasses.asdict(plan), "text": meta["plan"]}  # type: ignore[dict-item]
    report.say("D36 queues. Namespace lab, lab figures and not network figures.")
    for key in ("date", "commit", "tools", "host", "mode"):
        report.say(
            f"{key:<7} {meta[key]}"
            if key != "commit"
            else f"commit  {meta['commit']}, {meta['tree']}"
        )
    report.say(f"plan    {meta['plan']['text']}")  # type: ignore[index]
    report.say()
    return meta


def main() -> int:
    parser = argparse.ArgumentParser(
        description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter
    )
    parser.add_argument(
        "--label", default=datetime.now().strftime("%Y%m%d-%H%M%S"), help="kept in runs/LABEL"
    )
    parser.add_argument("--out", type=Path, help="keep the run here instead of runs/LABEL")
    parser.add_argument(
        "--quick", action="store_true", help="a short run; the numbers are no evidence"
    )
    parser.add_argument(
        "--configs",
        default=",".join(DEFAULT_CONFIGS),
        help=f"comma separated, of: {', '.join(CONFIGS)}",
    )
    parser.add_argument("--loss-runs", type=int, help="runs per configuration at 1 %% loss")
    parser.add_argument("--zero-runs", type=int, help="runs per configuration at 0 %% loss")
    parser.add_argument("--plain-runs", type=int, help="runs per configuration without netem")
    parser.add_argument("--no-sampled", action="store_true", help="leave out the sampled round")
    parser.add_argument(
        "--summarize", type=Path, metavar="DIR", help="print the tables of a finished run"
    )
    args = parser.parse_args()
    if args.summarize:
        print(
            summary_text(json.loads((args.summarize / "runs.json").read_text()), args.summarize),
            end="",
        )
        return 0

    configs = [CONFIGS[name] for name in args.configs.split(",")]
    if "0" not in args.configs.split(","):
        print("the control configuration 0 must be in --configs", file=sys.stderr)
        return 2
    plan = QUICK if args.quick else FULL
    plan = dataclasses.replace(
        plan,
        loss_runs=args.loss_runs or plan.loss_runs,
        zero_runs=args.zero_runs or plan.zero_runs,
        plain_runs=args.plain_runs or plan.plain_runs,
        sampled=not args.no_sampled,
    )
    out = (args.out or HERE / "runs" / args.label).resolve()
    if out.exists() and any(out.iterdir()):
        print(f"{out} exists and is not empty; choose another --label", file=sys.stderr)
        return 2
    for sub in ("raw", "lab"):
        (out / sub).mkdir(parents=True, exist_ok=True)
    report = Report(out)
    for number in p.SIGNALS:  # before anything that has to be cleaned up exists
        signal.signal(number, p.interrupt)
    private = Path(
        tempfile.mkdtemp(prefix="t20-")
    )  # the prefix that p.main() and its stale check use
    (private / "lab").mkdir()
    lock, locked, broke = -1, False, False
    env: Env | None = None
    s: Session | None = None
    meta: dict[str, Any] = {}
    before = real_system()
    started = time.monotonic()
    try:
        lock = p.take_lock()
        locked = True  # from here on the lab is ours, and only then may this run remove it
        meta = header(report, plan, args.quick, configs)
        remove_lab()  # a cold start
        pki = p.make_pki(private)
        report.say("The programs under test")
        copy_src = make_copy(private, report)
        differs = copy_differs_only_by_patch(copy_src)
        report.verdict(
            "K3a",
            not differs,
            "src/ and its patched copy differ in exactly the lines of patch.diff"
            if not differs
            else differs,
        )
        lab = KnobLab(private / "lab", pki)
        raw = out / "raw"
        env = Env(
            lab,
            report,
            plan.as_p20(),
            raw,
            out / "captures",
            None,
            (raw / "commands.txt").open("w"),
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
        report.verdict("L1", True, f"cold start; netem-lab check says '{done.stdout.strip()}'")
        lab.gateway()  # forwarding and the firewall; the programs come and go, the table stays
        p.no_metrics(env)
        s = Session(env, lab, copy_src, plan, configs, 500, [], out, raw)
        report.say()
        report.say("Without the tunnel")
        p.control_without_tunnel(env)
        report.say()
        report.say("Knob A on a live device")
        s.default_txq = probe_txqueuelen(s)
        # K3b: the programs find the patched module first (PYTHONPATH), not the one of the venv.
        lab.extra_env = (f"PYTHONPATH={copy_src}",)
        shown = env.lab.run(
            "client",
            "env",
            "PYTHONDONTWRITEBYTECODE=1",
            *lab.extra_env,
            sys.executable,
            "-B",
            "-c",
            "import busvpn.link as m; print(m.__file__)",
        ).stdout.strip()
        report.verdict(
            "K3b",
            shown.startswith(str(copy_src)),
            f"with the environment of the programs, busvpn.link is imported from {shown}",
        )
        report.say()
        series(
            s,
            f"Plain: no netem, {plan.plain_runs} rounds of {plan.plain_seconds} s",
            "throughput",
            plan.plain_runs,
            0.0,
        )
        p.segmentation(env, on=False, name="offload-off")
        p.set_netem(env, 1.0)
        series(
            s,
            f"Loss 1 %: {plan.loss_runs} rounds of {plan.loss_seconds} s "
            f"(baseline in the first {plan.baseline_runs})",
            "loss",
            plan.loss_runs,
            1.0,
        )
        if plan.sampled:
            series(
                s,
                "Loss 1 %, sampled round (client and server namespace read once a second)",
                "loss",
                1,
                1.0,
                sampled=True,
            )
        p.set_netem(env, 0.0)
        series(
            s,
            f"Loss 0 %: {plan.zero_runs} rounds of {plan.loss_seconds} s",
            "loss",
            plan.zero_runs,
            0.0,
        )
        report.say()
    except (Exception, pytest.fail.Exception, KeyboardInterrupt) as exc:
        broke = True
        report.say(f"ERROR  the run broke, what follows is not proven: {type(exc).__name__}: {exc}")
    finally:
        try:
            if env:
                env.commands.close()
                env.lab.teardown()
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

    if s and env:
        data = {"meta": meta, "recs": s.recs}
        (out / "runs.json").write_text(json.dumps(data, indent=1) + "\n")
        if not broke:
            try:
                verdicts(env, s.recs, configs, plan)
                (out / "summary.md").write_text(summary_text(data, out))
            except Exception as exc:  # a bug here must not hide the checks of the cleanup
                broke = True
                report.say(f"ERROR  the evaluation broke: {type(exc).__name__}: {exc}")

    left = [private.name] * private.exists()
    report.verdict(
        "C1",
        not left,
        "the throwaway PKI and the patched copy are deleted"
        if not left
        else f"LEFT BEHIND: {left}",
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
    stopped = [u for u in UNITS if after[f"systemctl is-active {u}"] != "inactive"]
    report.verdict(
        "C4",
        not stopped and after["ip netns list (busvpn-lan)"] == "absent",
        "the units busvpn-server and busvpn-lan of T21 are still inactive and the namespace "
        "busvpn-lan does not exist"
        if not stopped
        else f"units not inactive: {stopped}",
    )

    bad = [ident for ident, ok in report.results if not ok]
    seconds = time.monotonic() - started
    report.say()
    tag = " (not evidence)" if args.quick else ""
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
