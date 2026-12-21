#!/usr/bin/env python3
"""The tables of a T20 run, computed from its runs.json and nothing else.

    python3 -B evidence/2026-12-21-t20-performance/summarize.py runs/<label> [> summary.md]

performance.py calls this at the end of a run and keeps the text as summary.md. It can be run again
without the lab on any copy of the directory, so that every number of the README can be recomputed
from the raw measurements.
"""

from __future__ import annotations

import json
import math
import statistics
import sys
import textwrap
from pathlib import Path
from typing import Any

LABEL = (
    "Namespace lab, one VM, 2 CPUs; client, server, LAN host and iperf3 share the same CPUs. "
    "These are lab figures and not network figures; the CPU table says how busy the programs were."
)
LOSS = (0.0, 0.5, 1.0, 2.0)  # percent, in each direction of the WAN
DELAY_MS = 10  # in each direction, in the loss series
PATHS = ("baseline", "tunnel")

Rows = list[dict[str, Any]]


def median(values: list[float]) -> float:
    return statistics.median(values) if values else math.nan


def triple(values: list[float], digits: int = 1) -> str:
    """median (smallest to largest), the form of every cell."""
    if not values:
        return "-"
    low, high = min(values), max(values)
    return f"{median(values):.{digits}f} ({low:.{digits}f} to {high:.{digits}f})"


def percentile(values: list[float], share: float) -> float:
    ordered = sorted(values)
    if not ordered:
        return math.nan
    return ordered[min(len(ordered) - 1, math.ceil(share * len(ordered)) - 1)]


def ratio(top: list[float], bottom: list[float]) -> str:
    return f"{median(top) / median(bottom):.2f}" if top and bottom and median(bottom) else "-"


def percent_of(values: list[float], reference: list[float]) -> str:
    if not values or not reference or not median(reference):
        return "-"
    return f"{100 * median(values) / median(reference):.0f} %"


def dropped_share(netem: dict[str, int], device: str = "") -> float:
    """Percent of the packets that crossed the router (or one of its two qdiscs, c0 towards the
    client and s0 towards the server) and that netem dropped."""
    prefix = f"{device}_" if device else ""
    drops, passed = netem[f"{prefix}drops"], netem[f"{prefix}packets"]
    return 100 * drops / max(1, passed + drops)


def overlap(first: list[float], second: list[float]) -> str:
    """Whether the ranges (smallest to largest) of two sets of runs overlap. If they do, the two
    medians are not shown to differ, and a ratio above or below 1 means nothing."""
    if not first or not second:
        return "-"
    return (
        "ranges overlap"
        if max(min(first), min(second)) <= min(max(first), max(second))
        else "ranges apart"
    )


def para(text: str) -> list[str]:
    """A paragraph of the output, filled to 98 columns."""
    return [*textwrap.wrap(" ".join(text.split()), 98), ""]


def table(header: list[str], rows: list[list[str]]) -> list[str]:
    lines = ["| " + " | ".join(header) + " |", "| " + " | ".join([":-"] * len(header)) + " |"]
    return [*lines, *("| " + " | ".join(row) + " |" for row in rows), ""]


def summary_text(data: dict[str, Any]) -> str:
    """Every cell is the median of the repetitions with the smallest and the largest value. Runs
    with an error are left out of the numbers (check R4 names them) and never counted as 0."""
    meta = data["meta"]
    ticks = float(meta["ticks_per_second"])
    runs: Rows = [r for r in data["iperf"] if not r["error"]]
    pings: Rows = [p for p in data["ping"] if p["summary"]]

    def pick(
        series: str, path: str, direction: str | None = None, loss: float | None = None
    ) -> Rows:
        return [
            r
            for r in runs
            if r["series"] == series
            and r["path"] == path
            and direction in (None, r["direction"])
            and loss in (None, r["loss"])
        ]

    def mbit(rows: Rows) -> list[float]:
        return [r["mbit"] for r in rows]

    out = [f"# T20 performance, {meta['date']}", "", LABEL, ""]
    out += [f"Commit {meta['commit']}, {meta['tree']}. {meta['mode']}", ""]
    out += [f"- {meta['tools']}", f"- {meta['host']}", f"- {meta['plan']}", ""]
    out += para(
        "Every cell is the median of the repetitions, then the smallest and the largest value in "
        "brackets. n is the number of runs in the cell."
    )

    out += [f"## Throughput, iperf3 -t {meta['seconds']}, Mbit/s", ""]
    out += para(
        "iperf3's received bits per second. Retransmits are those of the sending iperf3. The last "
        "column lists every run, sorted, so that an outlier is visible."
    )
    rows = []
    for direction in ("fwd", "rev"):
        for path in PATHS:
            found = pick("throughput", path, direction)
            retransmits = [r["retransmits"] for r in found if r["retransmits"] >= 0]
            sorted_runs = " ".join(f"{v:.0f}" for v in sorted(mbit(found)))
            rows.append(
                [path, direction, str(len(found)), triple(mbit(found)), triple(retransmits, 0)]
                + [sorted_runs]
            )
    out += table(["Path", "Direction", "n", "Mbit/s", "Retransmits", "All runs, sorted"], rows)
    for direction in ("fwd", "rev"):
        both = [mbit(pick("throughput", path, direction)) for path in ("tunnel", "baseline")]
        out += [f"Tunnel / baseline, {direction}: {ratio(*both)} (ratio of the medians)", ""]

    out += ["### What the tunnel adds to the bytes", ""]
    out += para(
        "Tunnel runs only, from the kernel's counters. tun0 counts IP packets, so its bytes per "
        "payload byte are the IP and TCP headers of the inner connection (MTU 1400). The outer "
        "connection to port 8443 carries those packets plus the 3-byte frame header and the TLS "
        "record header and tag. The counters of eth0 are not used: on the veth links of the lab "
        "TCP sends aggregates of up to 64 KB, which count their headers once."
    )
    rows = []
    for direction, (tun_key, outer_key) in (
        ("fwd", ("tx_bytes", "acked")),
        ("rev", ("rx_bytes", "received")),
    ):
        found = pick("throughput", "tunnel", direction)
        inner = [r["tun"][tun_key] / r["payload"] for r in found if r["tun"]]
        outer = [r["outer"][outer_key] / r["tun"][tun_key] for r in found if r["tun"][tun_key]]
        rows.append([direction, str(len(found)), triple(inner, 3), triple(outer, 4)])
    head = ["Direction", "n", "tun0 bytes per payload byte", "Outer connection bytes per tun0 byte"]
    out += table(head, rows)

    out += ["## CPU time of the two busvpn programs during the throughput runs", ""]
    out += para(
        "utime + stime of the process (all threads, from /proc/<pid>/stat) over the window of the "
        "run, in percent of one core. The VM column is all CPUs together, in cores (of 2): it "
        "includes iperf3 and the kernel's network work, which a process does not show. Mbit/s per "
        "core is the throughput divided by the share of a core that the busier of the two programs "
        "used: an extrapolation to a full core, not a measured capacity (no program was at 100 %)."
    )
    rows = []
    for direction in ("fwd", "rev"):
        for path in ("tunnel", "baseline"):
            found = pick("throughput", path, direction)
            client = [100 * r["ticks_client"] / ticks / r["wall"] for r in found]
            server = [100 * r["ticks_server"] / ticks / r["wall"] for r in found]
            vm = [r["vm_ticks"] / ticks / r["wall"] for r in found]
            busier = [max(c, s) for c, s in zip(client, server, strict=True)]
            per_core = [r["mbit"] / (b / 100) for r, b in zip(found, busier, strict=True) if b]
            core = triple(per_core, 0) if path == "tunnel" else "(the programs are idle)"
            rows.append(
                [path, direction, str(len(found)), triple(client, 0), triple(server, 0)]
                + [triple(vm, 2), core]
            )
    head = ["Path", "Direction", "n", "client %", "server %", "VM, cores"]
    head += ["Mbit/s per core, extrapolated"]
    out += table(head, rows)

    reference = data.get("reference")
    if reference:
        out += ["## Reference: AES-256-GCM in OpenSSL alone, one core of this VM", ""]
        out += para(
            f"`{reference['command']}` runs the cipher that the handshake negotiates "
            "(TLS_AES_256_GCM_SHA384, T19). It is not a measurement of the VPN: it says how fast "
            "OpenSSL alone encrypts blocks of each size in this VM, to set next to the CPU table. "
            "A record of the tunnel carries one packet of at most 1400 bytes, so the 1024-byte "
            "column is the nearest. openssl counts kilobytes of 1000 bytes."
        )
        sizes = sorted(reference["kbytes"], key=int)
        speeds = [f"{0.008 * reference['kbytes'][size]:.0f}" for size in sizes]
        out += table(["Block, bytes", *sizes], [["Mbit/s", *speeds]])
        speed = 0.008 * reference["kbytes"].get("1024", 0)
        found = pick("throughput", "tunnel", "fwd")
        if speed and found:
            busier = [
                100 * max(r["ticks_client"], r["ticks_server"]) / ticks / r["wall"] for r in found
            ]
            out += para(
                f"At the median tunnel throughput of {median(mbit(found)):.0f} Mbit/s (the client "
                f"sends), encrypting that many bits at the 1024-byte speed takes "
                f"{100 * median(mbit(found)) / speed:.1f} % of one core. The busier busvpn program "
                f"used {median(busier):.0f} % of a core in those runs."
            )

    out += [f"## Latency, ping -c {meta['pings']} -i 0.2, milliseconds", ""]
    out += para(
        "avg and mdev (mean deviation) are ping's own summary of each run, then the median over "
        "the runs. Pooled: the round trip of every reply of all runs together. Loaded: the ping "
        "runs next to an iperf3 run on the same path, the client sending."
    )
    rows = []
    for series in ("idle", "loaded"):
        for path in PATHS:
            found = [p for p in pings if p["series"] == series and p["path"] == path]
            pooled = [ms for p in found for ms in p["rtts"]]
            # all pings of the series, also one that got no reply and has no summary line
            every = [p for p in data["ping"] if p["series"] == series and p["path"] == path]
            received = sum(p["received"] for p in every)
            sent = sum(p["sent"] for p in every)
            answered = f"{received} of {sent}"
            if series == "loaded" and sent:
                answered += f" ({100 * (sent - received) / sent:.1f} % lost)"
            rows.append(
                [series, path, str(len(found))]
                + [triple([p["summary"]["avg"] for p in found], 3)]
                + [triple([p["summary"]["mdev"] for p in found], 3)]
                + [f"{median(pooled):.3f}", f"{percentile(pooled, 0.99):.3f}", answered]
            )
    head = ["Series", "Path", "n", "avg of a run", "mdev of a run", "Pooled median", "Pooled 99 %"]
    out += table([*head, "Answered of sent"], rows)
    out += para(
        "The idle ping must be answered in full (check R4). The loaded ping is not required to be: "
        "while iperf3 fills the tunnel, tun0 drops what does not fit (backpressure, by design), "
        "so requests lost there are a result, and the last column gives their number. The check "
        "fails only if the ping tool fails or gets no reply at all."
    )
    for path in PATHS:
        values = mbit(pick("loaded", path))
        out += [
            f"iperf3 next to the loaded ping, {path}: {triple(values)} Mbit/s, n = {len(values)}"
        ]
    out += [""]

    out += ["## Set-up time of the client, milliseconds", ""]
    out += para(
        "From the start of the command (sudo, ip netns exec, Python and its imports, the TLS "
        "context) to the line 'connected to'. The kind 'capture' also runs tcpdump on the "
        "client's eth0, which splits the time: from the start to the SYN, then on the wire from "
        "the SYN to the ServerHello, to the client's answer (certificate, CertificateVerify, "
        "Finished) and to the server's WELCOME (TCP and the TLS 1.3 handshake with mutual "
        "authentication), and last from WELCOME to the line (the client opens tun0, adds the "
        "route and starts to watch the routes)."
    )
    rows = []
    for kind in ("plain", "capture"):
        found = [s for s in data["setup"] if s["kind"] == kind]
        wire = [s["wire"] for s in found if s["wire"]]

        def ms(key: str, wire: list[dict[str, float]] = wire) -> str:
            return triple([1000 * w[key] for w in wire], 1) if wire else "-"

        total = triple([1000 * s["launch_to_connected"] for s in found], 0)
        parts = ["launch_to_syn", "serverhello", "client_flight", "welcome", "welcome_to_connected"]
        in_order = " ".join(f"{1000 * s['launch_to_connected']:.0f}" for s in found)
        rows.append([kind, str(len(found)), total, *(ms(key) for key in parts), in_order])
    head = ["Kind", "n", "Start to 'connected'", "Start to SYN", "SYN to ServerHello"]
    head += ["SYN to the client's answer", "SYN to WELCOME", "WELCOME to 'connected'"]
    out += table([*head, "Start to 'connected', in the order of the runs"], rows)

    length = meta.get("loss_seconds", meta["seconds"])
    out += [f"## Packet loss on the WAN, iperf3 -t {length}, the client sends", ""]
    out += para(
        f"netem on the router: {DELAY_MS} ms delay and the loss in each direction, so a round trip "
        f"is {2 * DELAY_MS} ms plus the lab's own. Inner retransmits are those of iperf3's own TCP "
        "connection, outer retransmits those of the VPN's connection to port 8443 (tunnel only). "
        "Dropped is the share of the packets that each of the two qdiscs threw away, c0 towards "
        "the client and s0 towards the server (check R3). The client starts anew before every "
        "tunnel run. In the rows 'tunnel / baseline' the number is the ratio of the medians and "
        "the text says whether the ranges of the two sets of runs overlap: if they do, a ratio "
        "above 1 does not mean that the tunnel is faster."
    )
    rows = []
    for loss in LOSS:
        for path in PATHS:
            found = pick("loss", path, "fwd", loss)
            zero = mbit(pick("loss", path, "fwd", 0.0))
            outer = [r["outer"]["retrans"] for r in found if r["outer"]] if path == "tunnel" else []
            inner = [r["retransmits"] for r in found if r["retransmits"] >= 0]
            sides = [
                triple(
                    [dropped_share(r["netem"], dev) for r in found if "c0_drops" in r["netem"]], 2
                )
                for dev in ("c0", "s0")
            ]
            rows.append(
                [f"{loss:g} %", path, str(len(found)), triple(mbit(found))]
                + [percent_of(mbit(found), zero), triple(inner, 0), triple(outer, 0), *sides]
            )
        both = [mbit(pick("loss", path, "fwd", loss)) for path in ("tunnel", "baseline")]
        rows.append(
            [f"{loss:g} %", "tunnel / baseline", "", f"{ratio(*both)}, {overlap(*both)}"]
            + ["", "", "", "", ""]
        )
    head = ["Loss", "Path", "n", "Mbit/s", "Share of the same path at 0 %", "Inner retransmits"]
    out += table([*head, "Outer retransmits", "Dropped % c0", "Dropped % s0"], rows)

    out += ["### What iperf3's own connection saw in the loss runs", ""]
    out += para(
        "From the JSON of iperf3, the sender's side of its TCP connection: the round trip that the "
        "kernel measured (mean and largest of the run), the intervals of one second in which not "
        "one byte was sent, and the time at which the receiver had the last byte (the test itself "
        f"lasts {length} s; a later end means that data was still on its way). The path itself "
        f"takes {2 * DELAY_MS} ms; the rest of a round trip is time spent waiting somewhere on the "
        "way (queues, retransmissions of an outer connection). These figures do not say where."
    )
    rows = []
    for loss in LOSS:
        for path in PATHS:
            found = [r for r in pick("loss", path, "fwd", loss) if r.get("rtt_mean_ms", -1) >= 0]
            rows.append(
                [f"{loss:g} %", path, str(len(found))]
                + [triple([r["rtt_mean_ms"] for r in found], 0)]
                + [triple([r["rtt_max_ms"] for r in found], 0)]
                + [triple([r["zero_seconds"] for r in found], 0)]
                + [triple([r["receiver_end"] for r in found], 1)]
            )
    head = ["Loss", "Path", "n", "Mean round trip, ms", "Largest round trip, ms"]
    out += table([*head, f"Seconds without data (of {length})", "Receiver done at, s"], rows)
    control = pick("loss-gso-on", "baseline", "fwd", 1.0)
    if control:
        out += para(
            f"Control with the offloading of the devices left on (baseline, setting 1 %, n = "
            f"{len(control)}): {triple(mbit(control))} Mbit/s, netem dropped "
            f"{triple([dropped_share(r['netem']) for r in control], 2)} % of the packets."
        )
    return "\n".join(out) + "\n"


def main() -> int:
    if len(sys.argv) != 2:
        print(__doc__, file=sys.stderr)
        return 64
    print(summary_text(json.loads((Path(sys.argv[1]) / "runs.json").read_text())), end="")
    return 0


if __name__ == "__main__":
    sys.exit(main())
