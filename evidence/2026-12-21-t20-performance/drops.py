#!/usr/bin/env python3
"""T20 diagnostic, not a check: where do the packets and the time go in the tunnel runs?

    .venv/bin/python -B evidence/2026-12-21-t20-performance/drops.py [--label NAME] [--quick]

Two questions, both about iperf3's own TCP connection inside the tunnel.

1. Where are packets lost when the WAN has no loss? The full run showed 16 to 652 retransmits per
   10 s run at 0 % loss. Before and after each run this script reads the drop counters that the
   kernel keeps (every device of the three nodes, the qdisc drops, TCP counters that name a drop in
   a socket queue) and prints what grew.
2. Where does the data wait when the WAN does lose packets? iperf3 saw round trips of hundreds of
   milliseconds and seconds without a byte. During runs with loss the client's namespace is read
   once a second: the send queue and the unacknowledged data of the VPN's TCP connection to port
   8443 (`ss -tin`), and the queue and drops of tun0 (`tc -s`, `ip -s link`). The tun0 queue
   that the program reads from is not visible there when the kernel keeps it in the device itself.

It does not say which drop caused which retransmit. It uses the code of performance.py (cold
start, firewall, the TCP metrics switch, `measure`) and takes the same lock.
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
from datetime import datetime
from pathlib import Path
from typing import Any

import performance as p
import pytest
from performance import Env, Lab, Report, remove_lab, sudo_lab

NODES = ("client", "server", "lan")
# TcpExt counters that name a packet that a socket queue or the memory refused.
NSTAT = (
    "TcpExtTCPBacklogDrop",
    "TcpExtTCPRcvQDrop",
    "TcpExtTCPOFODrop",
    "TcpExtTCPMemoryPressures",
    "TcpExtPruneCalled",
    "TcpExtTCPRcvCollapsed",
    "TcpExtTCPZeroWindowDrop",
    "TcpExtTCPReqQFullDrop",
)


def snapshot(env: Env) -> dict[str, int]:
    """Every drop-like counter, named 'node device what'. Only counters are kept, not rates."""
    found: dict[str, int] = {}
    for node in NODES:
        links = json.loads(env.lab.run(node, "ip", "-s", "-j", "link", "show").stdout)
        for item in links:
            if item["ifname"] == "lo":
                continue
            for way in ("rx", "tx"):
                for key in ("dropped", "errors", "over_errors", "carrier_errors"):
                    if key in item["stats64"][way]:
                        found[f"{node} {item['ifname']} {way}_{key}"] = item["stats64"][way][key]
            for qdisc in json.loads(
                env.lab.run(node, "tc", "-s", "-j", "qdisc", "show", "dev", item["ifname"]).stdout
            ):
                if qdisc.get("root"):
                    found[f"{node} {item['ifname']} qdisc {qdisc['kind']} drops"] = qdisc["drops"]
                    found[f"{node} {item['ifname']} qdisc {qdisc['kind']} overlimits"] = qdisc[
                        "overlimits"
                    ]
        text = env.lab.run(node, "nstat", "-a", "-z", "-n").stdout  # -n: no history file
        for line in text.splitlines():
            fields = line.split()
            if len(fields) >= 2 and fields[0] in NSTAT:
                found[f"{node} {fields[0]}"] = int(fields[1])
    return found


def show(
    env: Env, run: p.Run, before: dict[str, int], after: dict[str, int], rows: list[Any]
) -> dict[str, Any]:
    grown = {key: after[key] - before[key] for key in after if after[key] != before.get(key, 0)}
    # Byte and packet counters are not in the snapshot, so everything here is a drop or an error.
    text = ", ".join(f"{key} +{value}" for key, value in sorted(grown.items())) or "nothing grew"
    env.report.say(
        f"  {run.name:<40}{run.mbit:8.1f} Mbit/s  inner retransmits {run.retransmits:4}  "
        f"outer {run.outer.get('retrans', '-')}"
    )
    env.report.say(f"      {text}")
    row = {"run": run.name, "mbit": run.mbit, "retransmits": run.retransmits, "grew": grown}
    rows.append(row)
    return row


# ---- question 2: where does the data wait --------------------------------------------------------


def parse_ss(text: str) -> dict[str, float]:
    """The VPN's connection from `ss -tinH` (two lines: the socket, then its details). The send
    queue is the bytes that the program has written and the peer has not yet acknowledged."""
    lines = text.strip().splitlines()
    if len(lines) != 2:
        raise RuntimeError(f"expected one connection to port {p.PORT}, ss printed:\n{text}")
    columns = lines[0].split()

    def number(name: str) -> float:
        found = re.search(rf"\b{name}:(\d+)", lines[1])
        return float(found[1]) if found else 0.0

    rtt = re.search(r"\brtt:([\d.]+)/", lines[1])
    retrans = re.search(r"\bretrans:\d+/(\d+)", lines[1])
    return {
        "send_q": float(columns[-3]),
        "notsent": number("notsent"),  # written to the socket, not yet sent once
        "unacked": number("unacked"),  # segments sent and not acknowledged
        "cwnd": number("cwnd"),
        "rto_ms": number("rto"),
        "rtt_ms": float(rtt[1]) if rtt else 0.0,
        "retrans": float(retrans[1]) if retrans else 0.0,
    }


def one_sample(env: Env) -> dict[str, float]:
    ss = env.lab.run(
        "client", "ss", "-tinH", "state", "established", f"( dport = :{p.PORT} )"
    ).stdout
    qdiscs = json.loads(
        env.lab.run("client", "tc", "-s", "-j", "qdisc", "show", "dev", "tun0").stdout
    )
    link = json.loads(env.lab.run("client", "ip", "-s", "-j", "link", "show", "dev", "tun0").stdout)
    root = next(q for q in qdiscs if q.get("root"))
    return {
        **parse_ss(ss),
        "tun0_backlog_bytes": float(root.get("backlog", 0)),
        "tun0_backlog_packets": float(root.get("qlen", 0)),
        "tun0_qdisc_drops": float(root.get("drops", 0)),
        "tun0_tx_dropped": float(link[0]["stats64"]["tx"]["dropped"]),
    }


def sampled_run(env: Env, loss: float, index: int, rows: list[Any]) -> None:
    """One tunnel run with loss, with the client's namespace read once a second meanwhile (a
    thread: `measure` waits for iperf3). Reading costs a few ms of CPU in a run that is nearly
    idle."""
    stop = threading.Event()
    samples: list[dict[str, float]] = []
    problems: list[str] = []
    started = time.monotonic()

    def work() -> None:
        while not stop.is_set():
            try:
                samples.append({"t": time.monotonic() - started, **one_sample(env)})
            except (Exception, pytest.fail.Exception) as exc:
                problems.append(f"{type(exc).__name__}: {exc}")
                return
            stop.wait(1.0)

    thread = threading.Thread(target=work, daemon=True)
    thread.start()
    try:
        before = snapshot(env)
        run = p.measure(env, "loss", "tunnel", "fwd", index, loss)
    finally:
        stop.set()
        thread.join(timeout=30)
    if problems:
        raise RuntimeError(f"the sampler stopped: {problems[0]}")
    row = show(env, run, before, snapshot(env), rows)

    def column(name: str) -> list[float]:
        return [sample[name] for sample in samples]

    name = f"sampler-loss{loss:g}-{index:02d}.tsv"
    keys = ["t", *sorted(k for k in samples[0] if k != "t")]
    table = "\t".join(keys) + "\n"
    table += "".join("\t".join(f"{sample[k]:.1f}" for k in keys) + "\n" for sample in samples)
    (env.raw / name).write_text(table)
    # What the send queue means in time: how long the rate of the run would take to drain it.
    rate = run.mbit * 1e6 / 8  # bytes per second, as the receiver counted
    queue = statistics.median(column("send_q"))
    summary = {
        "samples": len(samples),
        "send_q_median": queue,
        "send_q_max": max(column("send_q")),
        "notsent_max": max(column("notsent")),
        "unacked_max": max(column("unacked")),
        "cwnd_min": min(column("cwnd")),
        "cwnd_median": statistics.median(column("cwnd")),
        "cwnd_max": max(column("cwnd")),
        "rto_ms_max": max(column("rto_ms")),
        "tun0_backlog_packets_max": max(column("tun0_backlog_packets")),
        "tun0_backlog_bytes_max": max(column("tun0_backlog_bytes")),
        "median_send_q_in_seconds_at_the_rate_of_the_run": queue / rate if rate else -1.0,
        "raw": name,
    }
    row["sampled"] = summary
    env.report.say(
        f"      outer connection, {len(samples)} samples: send queue median {queue / 1e3:.0f} kB, "
        f"largest {summary['send_q_max'] / 1e3:.0f} kB (about "
        f"{summary['median_send_q_in_seconds_at_the_rate_of_the_run']:.1f} s at {run.mbit:.1f} "
        f"Mbit/s); written and not yet sent at most {summary['notsent_max'] / 1e3:.0f} kB; "
        f"segments in flight at most {summary['unacked_max']:.0f}; cwnd {summary['cwnd_min']:.0f} "
        f"to {summary['cwnd_max']:.0f} (median {summary['cwnd_median']:.0f}); largest rto "
        f"{summary['rto_ms_max']:.0f} ms"
    )
    env.report.say(
        f"      tun0 of the client: queue of its qdisc at most "
        f"{summary['tun0_backlog_packets_max']:.0f} packets "
        f"({summary['tun0_backlog_bytes_max'] / 1e3:.0f} kB); inner round trip "
        f"{run.rtt_mean_ms:.0f} ms mean, {run.rtt_max_ms:.0f} ms largest; {run.zero_seconds} of "
        f"{run.intervals} s without data"
    )


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--label", default="drops", help="the run is kept in runs/LABEL")
    parser.add_argument("--out", type=Path, help="keep the run here instead of runs/LABEL")
    parser.add_argument("--quick", action="store_true", help="a short run, no evidence")
    parser.add_argument(
        "--loss-seconds", type=int, help="length of the runs with loss (the plan's, 40 s)"
    )
    args = parser.parse_args()
    plan = p.QUICK if args.quick else p.FULL
    if args.loss_seconds:
        plan = dataclasses.replace(plan, loss_seconds=args.loss_seconds)
    count = 1 if args.quick else 3
    out = (args.out or p.HERE / "runs" / args.label).resolve()
    if out.exists() and any(out.iterdir()):
        print(f"{out} exists and is not empty; choose another --label", file=sys.stderr)
        return 2
    for sub in ("raw", "captures", "lab"):
        (out / sub).mkdir(parents=True, exist_ok=True)
    report = Report(out)
    for number in p.SIGNALS:  # before anything that has to be cleaned up exists
        signal.signal(number, p.interrupt)
    private = Path(tempfile.mkdtemp(prefix="t20-"))
    (private / "lab").mkdir()
    lock = -1
    locked = False
    env: Env | None = None
    rows: list[Any] = []
    broke = False
    try:
        lock = p.take_lock()
        locked = True  # from here on the lab is ours, and only then may this run remove it
        meta = p.header(report, plan, args.quick, None, Path(__file__))
        remove_lab()
        pki = p.make_pki(private)
        env = Env(
            Lab(private / "lab", pki),
            report,
            plan,
            out / "raw",
            out / "captures",
            None,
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
        env.server = env.lab.server()
        env.lab.gateway()
        p.no_metrics(env)
        report.say()
        report.say(f"1. Drop counters that grew during each run ({count} per point)")
        report.say(f"   tunnel, {plan.seconds} s")
        p.start_client(env)
        for direction in ("fwd", "rev"):
            for index in range(1, count + 1):
                before = snapshot(env)
                run = p.measure(env, "throughput", "tunnel", direction, index)
                show(env, run, before, snapshot(env), rows)
        report.say(f"   baseline (no tunnel), {plan.seconds} s")
        for direction in ("fwd", "rev"):
            for index in range(1, count + 1):
                before = snapshot(env)
                run = p.measure(env, "throughput", "baseline", direction, index)
                show(env, run, before, snapshot(env), rows)
        report.say(
            f"   tunnel, {plan.loss_seconds} s, 10 ms delay each way and no loss "
            "(the 0 % point of the loss series)"
        )
        p.stop_client(env)
        p.set_netem(env, 0.0)
        p.segmentation(env, on=False, name="offload-off")
        for index in range(1, count + 1):
            p.start_client(env)
            before = snapshot(env)
            run = p.measure(env, "loss", "tunnel", "fwd", index, 0.0)
            show(env, run, before, snapshot(env), rows)
            p.stop_client(env)
        report.say()
        report.say(
            f"2. Where the data waits when the WAN loses packets ({plan.loss_seconds} s runs)"
        )
        points = [(1.0, 1)] if args.quick else [(0.5, 1), (1.0, 1), (1.0, 2), (2.0, 1)]
        for loss, index in points:
            p.set_netem(env, loss)
            p.start_client(env)
            report.say(f"   tunnel, loss {loss:g} % #{index}")
            sampled_run(env, loss, index, rows)
            p.stop_client(env)
        meta["note"] = "diagnostic, no checks"
        (out / "drops.json").write_text(json.dumps({"meta": meta, "runs": rows}, indent=1) + "\n")
    except (Exception, pytest.fail.Exception, KeyboardInterrupt) as exc:
        broke = True
        report.say(f"ERROR  the run broke: {type(exc).__name__}: {exc}")
    finally:
        # Without the lock the lab belongs to another run, and removing it would destroy that run.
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
    netns = subprocess.run(["ip", "netns", "list"], capture_output=True, text=True).stdout.strip()
    report.say()
    report.say(
        f"{'ERROR' if broke else 'done'} at {datetime.now():%H:%M:%S}; namespaces left: [{netns}]"
    )
    report.close()
    return 2 if broke or (locked and netns) else 0


if __name__ == "__main__":
    sys.exit(main())
