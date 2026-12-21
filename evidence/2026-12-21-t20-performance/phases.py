#!/usr/bin/env python3
"""The loss runs second by second: what did iperf3's own connection see in the first 10 seconds
and in the rest of a 40 s run? (T20b, F18d: the runs of 10 s of the first full run ended before
the inner connection retransmitted anything.)

    .venv/bin/python -B evidence/2026-12-21-t20-performance/phases.py RUN [RUN ...] > OUT.txt
    .venv/bin/python -B evidence/2026-12-21-t20-performance/phases.py --sampler RUN > OUT.txt
    .venv/bin/python -B evidence/2026-12-21-t20-performance/phases.py --band RUN > OUT.txt

RUN is a directory under runs/ (for example runs/full40 or runs/full). It reads
RUN/raw/iperf3-loss-*.json only, so it needs no lab. For each loss and path it gives the median
over the runs, with the smallest and the largest value in brackets, of what iperf3 printed for
each interval of one second: bytes sent, retransmits of the inner connection and the round trip
that the kernel measured. 'Window' is the seconds of the run: 0-10 is the length of the 10 s runs.

With --band RUN it reads RUN/runs.json and says how much of the R3 band each netem qdisc used (the
band of performance.loss_took_effect: 50 % of the expected drops, or 4 standard
deviations if wider).

With --sampler RUN (a run of drops.py) it reads RUN/raw/sampler-*.tsv, what drops.py sampled once a
second at the client during a lossy run, and puts it next to the JSON of iperf3 for the same run.
"""

from __future__ import annotations

import csv
import json
import math
import re
import statistics
import sys
from pathlib import Path

from summarize import triple

FILE = re.compile(
    r"iperf3-loss-(?P<path>tunnel|baseline)-fwd-loss(?P<loss>[\d.]+)-(?P<index>\d+)\.json"
)
WINDOWS = ((0, 10), (10, 40))


def read(run: Path) -> dict[tuple[str, float], list[list[dict[str, float]]]]:
    """(path, loss) -> for every run the list of its intervals (bytes, retransmits, rtt in ms)."""
    found: dict[tuple[str, float], list[list[dict[str, float]]]] = {}
    for file in sorted((run / "raw").glob("iperf3-loss-*.json")):
        match = FILE.fullmatch(file.name)
        if match is None:  # iperf3-loss-gso-on-*: the control, not this table
            continue
        data = json.loads(file.read_text())
        intervals = [
            {
                "bytes": i["sum"]["bytes"],
                "retransmits": i["streams"][0].get("retransmits", 0),
                "rtt": i["streams"][0].get("rtt", 0) / 1000,
            }
            for i in data.get("intervals", [])
        ]
        found.setdefault((match["path"], float(match["loss"])), []).append(intervals)
    return found


def window(runs: list[list[dict[str, float]]], first: int, last: int) -> list[list[float]]:
    """Per run: retransmits, seconds without data, mean round trip in ms, seconds in the window."""
    rows = []
    for intervals in runs:
        part = intervals[first:last]
        if len(part) < last - first:  # the run was shorter than the window
            continue
        rows.append(
            [
                sum(i["retransmits"] for i in part),
                sum(1 for i in part if i["bytes"] == 0),
                statistics.mean(i["rtt"] for i in part),
            ]
        )
    return rows


def first_retransmit(runs: list[list[dict[str, float]]]) -> str:
    """The second of the first retransmit in each run (counted from 1), or 'none'."""
    seconds = [
        next((n for n, i in enumerate(intervals, 1) if i["retransmits"]), None)
        for intervals in runs
    ]
    seen = [s for s in seconds if s is not None]
    return f"{triple(seen, 0)}, none in {len(seconds) - len(seen)} of {len(seconds)}"


def sampler(run: Path) -> None:
    """One row per lossy run that drops.py sampled: the send queue of the outer connection (the
    kernel's Send-Q of the socket to port 8443, written and not yet acknowledged), the drops at
    tun0, and what iperf3's own connection reported for the same run."""
    print(f"{run.name}: sampled once a second at the client, from {run}/raw/sampler-*.tsv")
    print()
    print(
        "| Run | Samples | Send queue, median / largest, kB | Samples at 95 % or more of largest "
        "| tx_dropped of tun0 | Drops and backlog of its qdisc | Inner retransmits "
        "| Mean inner round trip, ms | Seconds without data |"
    )
    print("| :- | :- | :- | :- | :- | :- | :- | :- | :- |")
    for file in sorted((run / "raw").glob("sampler-loss*.tsv")):
        name = file.stem.removeprefix("sampler-")  # loss0.5-01
        rows = list(csv.DictReader(file.open(), delimiter="\t"))
        queue = [float(r["send_q"]) for r in rows]
        top = max(queue)
        full = sum(1 for q in queue if q >= 0.95 * top)
        data = json.loads(
            (
                run / "raw" / f"iperf3-{name.replace('loss', 'loss-tunnel-fwd-loss')}.json"
            ).read_text()
        )
        sender = data["end"]["streams"][0]["sender"]
        silent = sum(1 for i in data["intervals"] if i["sum"]["bytes"] == 0)
        dropped = max(float(r["tun0_tx_dropped"]) for r in rows)
        qdisc = max(float(r["tun0_qdisc_drops"]) for r in rows)
        backlog = max(float(r["tun0_backlog_packets"]) for r in rows)
        cells = [
            name,
            str(len(rows)),
            f"{statistics.median(queue) / 1000:.0f} / {top / 1000:.0f}",
            f"{full} of {len(rows)}",
            f"{dropped:.0f}",
            f"{qdisc:.0f} drops, at most {backlog:.0f} packets",
            str(sender["retransmits"]),
            f"{sender['mean_rtt'] / 1000:.0f}",
            f"{silent} of {len(data['intervals'])}",
        ]
        print("| " + " | ".join(cells) + " |")
    print()


def band(run: Path) -> None:
    """For every lossy run and each of the qdiscs c0 and s0: the drops that were expected, the
    drops that were counted, and the deviation as a share of the band that R3 accepts."""
    readings = []
    for r in json.loads((run / "runs.json").read_text())["iperf"]:
        if r["series"] != "loss" or not r["loss"]:
            continue
        for device in ("c0", "s0"):
            drops = r["netem"][f"{device}_drops"]
            seen = r["netem"][f"{device}_packets"] + drops
            expected = seen * r["loss"] / 100
            accepted = max(0.5 * expected, 4 * math.sqrt(expected))
            readings.append((device, expected, abs(drops - expected), accepted))
    wide = [x for x in readings if 4 * math.sqrt(x[1]) > 0.5 * x[1]]
    fixed = [x for x in readings if x[2] > 0.5 * x[1]]
    print(f"{run.name}: R3 band, from {run}/runs.json")
    print(f"readings (lossy runs x 2 qdiscs): {len(readings)}")
    print(
        f"with fewer than 64 expected drops, where 4 standard deviations are wider than 50 %: "
        f"{len(wide)}, on {sorted({x[0] for x in wide})}, expected drops from "
        f"{min(x[1] for x in readings):.1f}"
    )
    print(
        f"readings that a fixed band of 50 % of the expected drops would have failed: {len(fixed)}"
    )
    print(
        "largest deviation as a share of the accepted band: "
        f"{max(x[2] / x[3] for x in readings):.2f}"
    )


def main() -> int:
    if sys.argv[1:2] == ["--band"]:
        band(Path(sys.argv[2]))
        return 0
    if sys.argv[1:2] == ["--sampler"]:
        sampler(Path(sys.argv[2]))
        return 0
    for argument in sys.argv[1:]:
        run = Path(argument)
        found = read(run)
        seconds = max((len(r) for runs in found.values() for r in runs), default=0)
        print(f"{run.name}: loss runs of {seconds} s, from {run}/raw/iperf3-loss-*.json")
        print()
        print(
            "| Loss | Path | n | Window, s | Inner retransmits | Seconds without data "
            "| Mean round trip, ms | Second of the first retransmit |"
        )
        print("| :- | :- | :- | :- | :- | :- | :- | :- |")
        for (path, loss), runs in sorted(found.items(), key=lambda kv: (kv[0][1], kv[0][0])):
            for first, last in WINDOWS:
                if last > seconds:
                    continue
                rows = window(runs, first, last)
                cells = [triple([r[k] for r in rows], 0) for k in range(3)]
                after = first_retransmit(runs) if first == 0 else ""
                line = " | ".join(
                    [f"{loss:g} %", path, str(len(rows)), f"{first}-{last}", *cells, after]
                )
                print(f"| {line} |")
        print()
    return 0


if __name__ == "__main__":
    sys.exit(main())
