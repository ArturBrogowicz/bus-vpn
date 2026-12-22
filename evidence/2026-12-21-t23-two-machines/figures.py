#!/usr/bin/env python3
"""T23 stage 2: the figures of the two-machine runs, from the committed files only.

    cd evidence/2026-12-21-t23-two-machines
    python3 -I -B figures.py            # prints the tables (Markdown)
    python3 -I -B figures.py --check    # exit 0 only if figures.txt and the block in README.md
                                        # are byte for byte what this script prints now

Inputs, for each run set under runs/: client/results.json (the client's raw numbers),
client/verdicts.txt, server/verdicts.txt, server/crosscheck.txt, server/cpu-per-run.tsv.
Every cell is the median of the runs of a series, then the smallest and the largest value in
brackets. No run is left out. The median, the smallest and the largest of the throughput and the
set-up time, and the 99 % of the pings, are also looked up in the client's own summary.md,
which is made by other code (client.py): if the two disagree, nothing is printed.
"""

from __future__ import annotations

import argparse
import csv
import json
import math
import re
import statistics
import sys
from dataclasses import dataclass
from pathlib import Path

sys.dont_write_bytecode = True

HERE = Path(__file__).resolve().parent
RUN_SETS = ("two-vms", "two-vms-2")
BEGIN = "<!-- figures:begin -->"
END = "<!-- figures:end -->"
LABEL = "two VirtualBox VMs on one laptop, host-only network"


class Mismatch(Exception):
    pass


def cell(values: list[float], digits: int) -> str:
    """median (smallest to largest), the form of every cell; the same as in client.py"""
    if not values:
        return "-"
    low, high, middle = min(values), max(values), statistics.median(values)
    return f"{middle:.{digits}f} ({low:.{digits}f} to {high:.{digits}f})"


def percentile(values: list[float], share: float) -> float:
    """nearest rank, the same as in client.py"""
    ordered = sorted(values)
    return ordered[min(len(ordered) - 1, math.ceil(share * len(ordered)) - 1)] if ordered else 0.0


@dataclass
class Checks:
    passed: int
    failed: list[str]

    def text(self) -> str:
        total = self.passed + len(self.failed)
        if not self.failed:
            return f"PASS, {self.passed} of {total}"
        return f"FAIL, {self.passed} of {total} (failed: {', '.join(self.failed)})"


VERDICT = re.compile(r"^(PASS|FAIL)\s+(\S+)")
RESULT = re.compile(r"^RESULT: (PASS|FAIL), (\d+) of (\d+) checks")


def read_checks(path: Path) -> Checks:
    """The verdict lines of a file, and the RESULT line that must agree with them."""
    passed = 0
    failed: list[str] = []
    result: re.Match[str] | None = None
    for line in path.read_text().splitlines():
        match = VERDICT.match(line)
        if match:
            if match.group(1) == "PASS":
                passed += 1
            else:
                failed.append(match.group(2))
        result = RESULT.match(line) or result
    if result is None:
        raise Mismatch(f"{path}: no RESULT line")
    total = int(result.group(3))
    if passed + len(failed) != total or (result.group(1) == "PASS") != (not failed):
        raise Mismatch(f"{path}: the verdict lines and the RESULT line disagree")
    if not failed and int(result.group(2)) != total:
        raise Mismatch(f"{path}: RESULT says {result.group(2)} of {total}")
    return Checks(passed, failed)


@dataclass
class RunSet:
    label: str
    started: str
    client_checks: Checks
    server_checks: Checks
    cross_checks: Checks
    throughput: dict[tuple[str, str], list[float]]
    pings: dict[tuple[str, str], list[list[float]]]
    ping_counts: dict[tuple[str, str], tuple[int, int]]
    setup_ms: list[float]
    cpu: dict[tuple[str, str], list[tuple[float, float]]]
    summary: str
    server_logs: dict[str, tuple[int, float]]


SERVER_TEST = re.compile(r"Server listening on 5201 \(test #\d+\)")
SERVER_RATE = re.compile(
    r"^\[\s*\d+\]\s+0\.00-\s*[\d.]+\s+sec\s+[\d.]+ \w+\s+([\d.]+) ([MG])bits/sec"
    r"\s+(?:\d+\s+)?(sender|receiver)\s*$",
    re.MULTILINE,
)


def server_log_difference(
    base: Path, runs: list[dict[str, object]], path: str
) -> tuple[int, float]:
    """Every iperf3 run of the client against the same test in the log of the iperf3 server on
    the other machine: (number of tests, largest difference in %). The tests are paired in the
    order of their start; the side that the server's line is about must fit the direction."""
    log = "iperf3-lan.log" if path == "tunnel" else "iperf3-baseline.log"
    text = (base / "server" / log).read_text()
    tests = [t for t in SERVER_TEST.split(text)[1:] if "Accepted connection" in t]
    mine = sorted(
        (r for r in runs if r["path"] == path), key=lambda r: float(str(r["start_epoch"]))
    )
    if len(tests) != len(mine):
        raise Mismatch(f"{base.name}: {len(mine)} {path} runs of the client, {len(tests)} tests")
    worst = 0.0
    for run, test in zip(mine, tests, strict=True):
        last = SERVER_RATE.findall(test)[-1]
        rate = float(last[0]) * (1000 if last[1] == "G" else 1)
        if last[2] != ("receiver" if run["direction"] == "fwd" else "sender"):
            raise Mismatch(f"{base.name}: {path} {run['direction']} run, server line is {last[2]}")
        worst = max(worst, abs(rate - float(str(run["mbit"]))) / float(str(run["mbit"])) * 100)
    if worst > 1.0:
        raise Mismatch(f"{base.name}: {path}: the server's iperf3 log differs by {worst:.2f} %")
    return len(mine), worst


def load(label: str) -> RunSet:
    base = HERE / "runs" / label
    results = json.loads((base / "client" / "results.json").read_text())
    throughput: dict[tuple[str, str], list[float]] = {}
    for run in results["runs"]:
        if run["series"] == "throughput" and not run["error"]:
            throughput.setdefault((run["path"], run["direction"]), []).append(run["mbit"])
    pings: dict[tuple[str, str], list[list[float]]] = {}
    counts: dict[tuple[str, str], tuple[int, int]] = {}
    for ping in results["pings"]:
        key = (ping["series"], ping["path"])
        pings.setdefault(key, []).append(ping["rtts"])
        sent, got = counts.get(key, (0, 0))
        counts[key] = (sent + ping["sent"], got + ping["received"])
    setup = [
        (start["connected_epoch"] - start["start_epoch"]) * 1000
        for start in results["starts"]
        if start["kind"] == "setup"
    ]
    cpu: dict[tuple[str, str], list[tuple[float, float]]] = {}
    with (base / "server" / "cpu-per-run.tsv").open(newline="") as handle:
        for row in csv.DictReader(handle, delimiter="\t"):
            key = (row["series"], row["direction"])
            cpu.setdefault(key, []).append(
                (float(row["client_cpu_percent"]), float(row["server_cpu_percent"]))
            )
    return RunSet(
        label=label,
        started=results["started"],
        client_checks=read_checks(base / "client" / "verdicts.txt"),
        server_checks=read_checks(base / "server" / "verdicts.txt"),
        cross_checks=read_checks(base / "server" / "crosscheck.txt"),
        throughput=throughput,
        pings=pings,
        ping_counts=counts,
        setup_ms=setup,
        cpu=cpu,
        summary=(base / "client" / "summary.md").read_text(),
        server_logs={
            path: server_log_difference(base, results["runs"], path)
            for path in ("baseline", "tunnel")
        },
    )


def throughput_cell(data: RunSet, path: str, direction: str) -> str:
    text = cell(data.throughput[(path, direction)], 1)
    if not any(
        line.startswith(f"| {path} | {direction} |") and f"| {text} |" in line
        for line in data.summary.splitlines()
    ):
        raise Mismatch(f"{data.label}: {path} {direction} {text} is not in the client's summary.md")
    return text


def setup_cell(data: RunSet) -> str:
    text = cell(data.setup_ms, 0)
    if f"'connected to': {text};" not in data.summary.replace("\n", " "):
        raise Mismatch(f"{data.label}: set-up time {text} is not in the client's summary.md")
    return text


def ping_cells(data: RunSet, series: str, path: str) -> tuple[str, str, str]:
    runs = data.pings[(series, path)]
    pooled = [rtt for rtts in runs for rtt in rtts]
    sent, got = data.ping_counts[(series, path)]
    p99 = f"{percentile(pooled, 0.99):.3f}"
    answered = f"{got} of {sent}"
    row = next(
        line for line in data.summary.splitlines() if line.startswith(f"| {series} | {path} |")
    )
    if f"| {p99} |" not in row or f"| {answered} |" not in row:
        raise Mismatch(f"{data.label}: {series} {path} {p99} {answered} is not in summary.md")
    medians = [statistics.median(rtts) for rtts in runs]
    return cell(medians, 3), p99, answered


def cpu_cell(data: RunSet, series: str, direction: str, side: int) -> str:
    return cell([pair[side] for pair in data.cpu[(series, direction)]], 1)


def busiest(data: RunSet) -> str:
    return cell([max(pair) for pairs in data.cpu.values() for pair in pairs], 1)


def server_busier(data: RunSet) -> str:
    """In how many runs of each direction the server program used more CPU than the client's."""
    parts = []
    for direction in ("fwd", "rev"):
        pairs = [p for (_, d), runs in data.cpu.items() if d == direction for p in runs]
        parts.append(
            f"{direction} {sum(1 for client, server in pairs if server > client)} of {len(pairs)}"
        )
    return ", ".join(parts)


def render() -> str:
    sets = [load(label) for label in RUN_SETS]
    one, two = sets
    out: list[str] = []
    out.append(
        f"{LABEL} (192.168.56.0/24; not a physical network and not the namespace lab). "
        f"Run 1 is `{one.label}` (client started {one.started}), run 2 is `{two.label}` "
        f"(client started {two.started})."
    )
    out.append("")
    out.append("Checks of the three scripts")
    out.append("")
    out.append("| Script | Run 1 | Run 2 |")
    out.append("| :- | :- | :- |")
    for name, attr in (
        ("client.py", "client_checks"),
        ("server.py", "server_checks"),
        ("crosscheck.py", "cross_checks"),
    ):
        out.append(f"| {name} | {getattr(one, attr).text()} | {getattr(two, attr).text()} |")
    out.append("")
    out.append("Throughput, iperf3 -t 10, Mbit/s, median (smallest to largest) of 5 runs")
    out.append("")
    out.append("| Path | Direction | Run 1 | Run 2 |")
    out.append("| :- | :- | :- | :- |")
    for path in ("baseline", "tunnel"):
        for direction in ("fwd", "rev"):
            out.append(
                f"| {path} | {direction} | {throughput_cell(one, path, direction)} "
                f"| {throughput_cell(two, path, direction)} |"
            )
    for direction in ("fwd", "rev"):
        shares = []
        for data in sets:
            tunnel = statistics.median(data.throughput[("tunnel", direction)])
            baseline = statistics.median(data.throughput[("baseline", direction)])
            shares.append(f"{100 * tunnel / baseline:.1f} %")
        out.append(
            f"| tunnel as a share of baseline (medians) | {direction} | {shares[0]} | {shares[1]} |"
        )
    out.append("")
    out.append(
        "Mbit/s of the client against the log of the iperf3 server on the other machine, "
        "all iperf3 runs (probe, throughput and loaded), tests paired in order"
    )
    out.append("")
    out.append(
        "| Path | Run 1: tests | Run 1: largest difference "
        "| Run 2: tests | Run 2: largest difference |"
    )
    out.append("| :- | :- | :- | :- | :- |")
    for path in ("baseline", "tunnel"):
        cells = [
            f"{data.server_logs[path][0]} | {data.server_logs[path][1]:.2f} %" for data in sets
        ]
        out.append(f"| {path} | {cells[0]} | {cells[1]} |")
    out.append("")
    out.append(
        "Round trip, ping -c 100 -i 0.2 (loaded: 40 pings during an iperf3 run), milliseconds"
    )
    out.append("")
    out.append(
        "| Series | Path | Run 1: median of a run (smallest to largest of 5) | Run 1: pooled 99 % "
        "| Run 1: answered | Run 2: median of a run (smallest to largest of 5) "
        "| Run 2: pooled 99 % | Run 2: answered |"
    )
    out.append("| :- | :- | :- | :- | :- | :- | :- | :- |")
    for series in ("idle", "loaded"):
        for path in ("baseline", "tunnel"):
            first = ping_cells(one, series, path)
            second = ping_cells(two, series, path)
            out.append(f"| {series} | {path} | " + " | ".join(first + second) + " |")
    out.append("")
    out.append("Set-up time of the client, milliseconds, median (smallest to largest) of 10 starts")
    out.append("")
    out.append("| From the start of the command to 'connected to' | Run 1 | Run 2 |")
    out.append("| :- | :- | :- |")
    out.append(f"| client | {setup_cell(one)} | {setup_cell(two)} |")
    out.append("")
    out.append(
        "CPU time of the two VPN programs during the tunnel runs, % of one core, median "
        "(smallest to largest) of 5 runs; the server's readings are one a second"
    )
    out.append("")
    out.append(
        "| Series | Direction | Run 1: client | Run 1: server | Run 2: client | Run 2: server |"
    )
    out.append("| :- | :- | :- | :- | :- | :- |")
    for series, direction in (("throughput", "fwd"), ("throughput", "rev"), ("loaded", "fwd")):
        cells = [cpu_cell(data, series, direction, side) for data in sets for side in (0, 1)]
        out.append(f"| {series} | {direction} | " + " | ".join(cells) + " |")
    out.append("")
    out.append("The busier of the two VPN programs in each of the 15 tunnel runs of a run set")
    out.append("")
    out.append("| | Run 1 | Run 2 |")
    out.append("| :- | :- | :- |")
    out.append(f"| % of one core, median (smallest to largest) | {busiest(one)} | {busiest(two)} |")
    out.append(
        f"| runs in which the server program used more than the client program "
        f"| {server_busier(one)} | {server_busier(two)} |"
    )
    return "\n".join(out) + "\n"


def readme_block(text: str) -> str | None:
    start = text.find(BEGIN + "\n")
    end = text.find(END)
    if start < 0 or end < start:
        return None
    return text[start + len(BEGIN) + 1 : end]


def main() -> int:
    parser = argparse.ArgumentParser(
        description=__doc__, formatter_class=argparse.RawTextHelpFormatter
    )
    parser.add_argument(
        "--check", action="store_true", help="compare with figures.txt and README.md"
    )
    args = parser.parse_args()
    try:
        text = render()
    except (Mismatch, OSError, KeyError, ValueError) as exc:
        print(f"ERROR  {type(exc).__name__}: {exc}", file=sys.stderr)
        return 2
    if not args.check:
        sys.stdout.write(text)
        return 0
    stored = (HERE / "figures.txt").read_text() if (HERE / "figures.txt").exists() else None
    block = readme_block((HERE / "README.md").read_text())
    bad = [
        name
        for name, other in (("figures.txt", stored), ("the block in README.md", block))
        if other != text
    ]
    if bad:
        print("DIFFERENT from " + " and ".join(bad), file=sys.stderr)
        return 1
    print(
        "OK  figures.txt and the block in README.md are byte for byte what this script "
        f"prints ({len(text)} bytes)"
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
