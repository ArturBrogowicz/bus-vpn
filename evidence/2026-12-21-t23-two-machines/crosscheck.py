#!/usr/bin/env python3
"""T23: puts the two sides together. The client VM says what it did and counted, the server VM says
what it saw and counted. Where both speak of the same thing, the numbers must agree.

    .venv/bin/python -B evidence/2026-12-21-t23-two-machines/crosscheck.py \\
        --client-tar t23-client-....tar --server-dir runs/NAME/server

Reads only. The tar is never extracted (it came from another machine): single members are read in
memory, by name. Writes `crosscheck.txt` and `cpu-per-run.tsv` next to the server's results.
Exit code 0: every check passed. 1: a check failed. 2: the input is unusable.
"""

from __future__ import annotations

import argparse
import json
import os
import re
import sys
import tarfile
import time
from pathlib import Path
from typing import Any

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
sys.dont_write_bytecode = True

import common  # noqa: E402
from common import ACCEPTED, Report, Traffic  # noqa: E402

TICKS = os.sysconf("SC_CLK_TCK")
MAX_SPREAD = 1.0  # seconds: the clock offset must be the same for every session to within this
MEMBER_LIMIT = 50_000_000  # a text member of the tar larger than this is not read


class Unusable(Exception):
    """The input is not what the scripts make."""


def read_tar(path: Path) -> tuple[dict[str, Any], dict[str, str], str]:
    """results.json, the client's logs (name -> text) and verdicts.txt, read from the tar."""
    results: dict[str, Any] | None = None
    logs: dict[str, str] = {}
    verdicts = ""
    with tarfile.open(path) as archive:
        for member in archive:
            if not member.isfile() or member.size > MEMBER_LIMIT:
                continue
            _, _, name = member.name.partition("/")
            if name not in ("results.json", "verdicts.txt") and not re.fullmatch(
                r"raw/busvpn-client-[\w-]+\.log", name
            ):
                continue
            handle = archive.extractfile(member)
            if handle is None:
                continue
            text = handle.read().decode(errors="replace")
            if name == "results.json":
                results = json.loads(text)
            elif name == "verdicts.txt":
                verdicts = text
            else:
                logs[Path(name).name] = text
    if results is None or not verdicts:
        raise Unusable(f"{path} has no results.json or verdicts.txt: is it a client tar?")
    return results, logs, verdicts


def failures(verdicts: str) -> list[str]:
    return [line.split()[1] for line in verdicts.splitlines() if line.startswith("FAIL")]


def read_samples(path: Path) -> list[tuple[float, int, int, int]]:
    rows = []
    for line in path.read_text().splitlines()[1:]:
        t, k, b, a = line.split("\t")
        rows.append((float(t), int(k), int(b), int(a)))
    return rows


def main() -> int:
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawTextHelpFormatter)
    p.add_argument("--client-tar", type=Path, required=True)
    p.add_argument("--server-dir", type=Path, required=True)
    o = p.parse_args()
    started = time.monotonic()
    try:
        client, logs, client_verdicts = read_tar(o.client_tar)
        server = json.loads((o.server_dir / "results.json").read_text())
        server_verdicts = (o.server_dir / "verdicts.txt").read_text()
        journal = (o.server_dir / "journal.txt").read_text()
        lan_log = (o.server_dir / "iperf3-lan.log").read_text()
        base_log = (o.server_dir / "iperf3-baseline.log").read_text()
        samples = read_samples(o.server_dir / "cpu-samples.tsv")
    except (OSError, ValueError, tarfile.TarError, Unusable) as exc:
        print(f"ERROR  the input is unusable: {type(exc).__name__}: {exc}", file=sys.stderr)
        return 2
    report = Report(o.server_dir / "crosscheck.txt")
    report.say("T23 crosscheck: the client VM and the server VM against each other")
    report.say(
        f"client  {o.client_tar.name}: {client.get('label')}, started {client.get('started')}"
    )
    report.say(f"server  {o.server_dir}")
    report.say()
    try:
        judge(report, o, client, logs, client_verdicts, server, server_verdicts, journal)
        judge_traffic(report, client, server, lan_log, base_log)
        report.verdict(
            "X9",
            server["marker_requests"] == client["marker_pings"] == server["marker_replies"],
            f"the marker ping of phase A: the client sent {client['marker_pings']} echo requests "
            f"to the LAN host, the LAN host's interface on the server saw "
            f"{server['marker_requests']} "
            f"requests and {server['marker_replies']} replies: all of them, none more",
        )
        judge_cpu(report, o, client, server, journal, samples)
    except (KeyError, ValueError, IndexError) as exc:
        report.say(
            f"ERROR  the results do not have the expected shape: {type(exc).__name__}: {exc}"
        )
        report.result(started, broke=True)
        return 2
    return report.result(started)


def pairs(
    client: dict[str, Any], journal: str
) -> list[tuple[dict[str, Any], common.ServerSession]]:
    """The client's starts and the server's sessions, in the order in which they happened."""
    starts = sorted(
        (s for s in client["starts"] if s["connected_epoch"]), key=lambda s: s["connected_epoch"]
    )
    sessions = common.server_sessions(journal)
    return list(zip(starts, sessions, strict=False))


def judge(
    report: Report,
    o: argparse.Namespace,
    client: dict[str, Any],
    logs: dict[str, str],
    client_verdicts: str,
    server: dict[str, Any],
    server_verdicts: str,
    journal: str,
) -> None:
    starts = [s for s in client["starts"] if s["connected_epoch"]]
    sessions = common.server_sessions(journal)
    matched = pairs(client, journal)
    report.verdict(
        "X0",
        not failures(client_verdicts) and not failures(server_verdicts),
        f"each side's own checks: client failed {failures(client_verdicts) or 'none'}, server "
        f"failed {failures(server_verdicts) or 'none'} (verdicts.txt of both)",
    )
    report.verdict(
        "X1",
        len(starts) == len(sessions) and bool(sessions),
        f"the client connected {len(starts)} time(s) and the server logged {len(sessions)} "
        f"session(s) of {server.get('client_name')!r} from {server.get('client_ip')}: one for "
        "every start, none more (the server's count is from its journal, the client's from its "
        "own logs)",
    )
    offsets = [s.started - c["connected_epoch"] for c, s in matched]
    offset = common.median(offsets)
    spread = max(offsets) - min(offsets) if offsets else 0.0
    report.verdict(
        "X2",
        bool(offsets) and spread < MAX_SPREAD,
        f"the clocks of the two VMs: the server's 'session started' is {offset * 1000:.0f} ms "
        f"after the client's 'connected to' (median over {len(offsets)} sessions, the same for "
        f"all of them to within {spread * 1000:.0f} ms; it is the offset between the clocks plus "
        "the part of the handshake that the client finishes last). Used to put the server's "
        "readings next to the client's runs",
    )
    bad = []
    for number, (c, s) in enumerate(matched, 1):
        ours = common.traffic(c["summary"])
        if ours is None or s.to_client is None or s.from_client is None:
            bad.append(f"#{number}: no counters ({c['summary']!r} / {s.why!r})")
            continue
        sent, got = ours
        if (sent.packets, sent.bytes) != (s.from_client.packets, s.from_client.bytes):
            bad.append(
                f"#{number}: client sent {sent.text()}, server received {s.from_client.text()}"
            )
        if (got.packets, got.bytes) != (s.to_client.packets, s.to_client.bytes):
            bad.append(f"#{number}: client received {got.text()}, server sent {s.to_client.text()}")
        for what in (sent, got, s.to_client, s.from_client):
            if what.dropped != "none":
                bad.append(f"#{number}: dropped {what.dropped}")
    total: list[Traffic] = []
    for _, s in matched:
        if s.from_client:
            total.append(s.from_client)
    report.verdict(
        "X3",
        bool(matched) and not bad,
        f"packets and bytes counted per session agree: {len(matched)} sessions, the client's "
        f"'to server' equals the server's 'from client' and the client's 'from server' equals the "
        f"server's 'to client'; nothing dropped on either side; {sum(t.packets for t in total)} "
        f"packets and {sum(t.bytes for t in total) / 1e6:.1f} MB from the client in all"
        + (f"; MISMATCH: {bad}" if bad else ""),
    )
    suites = []
    for c, _ in matched:
        text = logs.get(c["log"], "")
        found = re.search(r"verified, (TLSv\S+ \S+)\)", text)
        suites.append(found[1] if found else "?")
    wrong = [
        (c["log"], x, s.cipher) for (c, s), x in zip(matched, suites, strict=False) if x != s.cipher
    ]
    report.verdict(
        "X4",
        bool(matched) and not wrong,
        f"both ends negotiated the same protocol and cipher suite in every session: "
        f"{sorted({s.cipher for _, s in matched})}" + (f"; DIFFERENT: {wrong}" if wrong else ""),
    )
    first, last = min(c["connected_epoch"] for c in starts), max(c["end_epoch"] for c in starts)
    inside = [
        s
        for s in sessions
        if first + offset - MAX_SPREAD - 2 <= s.started
        and s.ended <= last + offset + MAX_SPREAD + 2
    ]
    report.verdict(
        "X5",
        len(inside) == len(sessions),
        f"all {len(sessions)} sessions of the server lie inside the time of the client's run "
        f"({len(inside)} do); the connection of another client during the run would show here",
    )


def judge_traffic(
    report: Report, client: dict[str, Any], server: dict[str, Any], lan_log: str, base_log: str
) -> None:
    runs = client["runs"]
    want = {
        path: sum(r["attempts"] for r in runs if r["path"] == path)
        for path in ("tunnel", "baseline")
    }
    lan = ACCEPTED.findall(lan_log)
    base = ACCEPTED.findall(base_log)
    report.verdict(
        "X6",
        len(lan) == want["tunnel"] and len(base) == want["baseline"],
        f"the iperf3 servers accepted as many connections as the client made: through the tunnel "
        f"{len(lan)} at the LAN host (the client's results: {want['tunnel']}), baseline "
        f"{len(base)} at the server's own address (client: {want['baseline']}); probes and second "
        "attempts included",
    )
    sources = sorted({ip for ip, _ in lan})
    base_sources = sorted({ip for ip, _ in base})
    report.verdict(
        "X7",
        sources == [server["tunnel_client"]] and base_sources == [server["client_ip"]],
        f"the LAN host saw every tunnel run from {sources} (the client's tunnel address, no NAT) "
        f"and the server saw every baseline run from {base_sources} (the client's own address); "
        "no run had the other address",
    )
    sent = sum(p["sent"] for p in client["pings"] if p["path"] == "baseline") + client.get(
        "preflight_pings", 0
    )
    seen = server["baseline_ping_requests"]
    report.verdict(
        "X8",
        sent == seen,
        f"the baseline pings: the client sent {sent} echo requests to the server's own address "
        f"({client.get('preflight_pings', 0)} before the start and the rest in the latency "
        f"series), the server's capture shows {seen}: none lost on the way and none that the "
        "client did not send",
    )


def judge_cpu(
    report: Report,
    o: argparse.Namespace,
    client: dict[str, Any],
    server: dict[str, Any],
    journal: str,
    samples: list[tuple[float, int, int, int]],
) -> None:
    matched = pairs(client, journal)
    offset = common.median([s.started - c["connected_epoch"] for c, s in matched])
    rows = []
    uncovered = 0
    for r in client["runs"]:
        if r["path"] != "tunnel" or r["series"] == "probe" or r["error"] or not r["wall"]:
            continue
        used = common.cpu_between(
            samples, r["start_epoch"] + offset, r["end_epoch"] + offset, TICKS
        )
        if used is None:
            uncovered += 1
            continue
        wall = r["end_epoch"] - r["start_epoch"]
        rows.append(
            (
                r["series"],
                r["direction"],
                r["index"],
                100 * r["ticks_client"] / TICKS / r["wall"],
                100 * used / wall,
                r["mbit"],
            )
        )
    with (o.server_dir / "cpu-per-run.tsv").open("w") as handle:
        handle.write("series\tdirection\tindex\tclient_cpu_percent\tserver_cpu_percent\tmbit_s\n")
        for row in rows:
            handle.write(
                "\t".join(f"{x:.1f}" if isinstance(x, float) else str(x) for x in row) + "\n"
            )
    groups: dict[tuple[str, str], list[tuple[float, float, float]]] = {}
    for series, direction, _, c, s, mbit in rows:
        groups.setdefault((series, direction), []).append((c, s, mbit))
    text = "; ".join(
        f"{series} {direction}: client {common.triple([g[0] for g in group], 0)} %, server "
        f"{common.triple([g[1] for g in group], 0)} % of one core at "
        f"{common.median([g[2] for g in group]):.0f} Mbit/s"
        for (series, direction), group in sorted(groups.items())
    )
    report.verdict(
        "X10",
        bool(rows) and not uncovered,
        f"CPU of the two VPN programs per tunnel run, median (smallest to largest) over the runs "
        f"({len(rows)} runs, cpu-per-run.tsv; the server's readings are one a second, so a run of "
        f"10 s has an error of about 10 %): {text or 'no runs'}"
        + (f"; {uncovered} run(s) outside the server's readings" if uncovered else ""),
    )


if __name__ == "__main__":
    sys.exit(main())
