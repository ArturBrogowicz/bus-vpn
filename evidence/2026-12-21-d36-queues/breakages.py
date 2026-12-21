#!/usr/bin/env python3
"""D36: can the checks fail? Damages one thing on purpose; the check named must turn FAIL.

    .venv/bin/python -B evidence/2026-12-21-d36-queues/breakages.py --break NAME [--out DIR]
    .venv/bin/python -B evidence/2026-12-21-d36-queues/breakages.py --selftest

--break runs d36.py in quick mode with three configurations (0, A64, B32k) and one function of it
replaced, so d36.py itself is not changed. The numbers of such a run are no evidence. Exit code 1 is
the expected one: a check failed.

--selftest needs no lab. It calls the judgement of X1 and E1 with made-up numbers in both
directions, because their input (a lower round trip with the long queue, a control that does not
exceed the limit) cannot be produced on purpose in a short run.
"""

from __future__ import annotations

import argparse
import dataclasses
import shutil
import sys
from pathlib import Path
from typing import Any

import d36
from d36 import Config

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))

BREAKS = {
    "knob-a-not-applied": "`ip link set txqueuelen` is skipped, the run still claims 64 (K1)",
    "knob-b-not-applied": "the variable of the patch is not given to the programs (K2, E1)",
    "unpatched-copy": "the copy of src/ is made without patch.diff (K3a, K2, E1)",
}


def break_pair_up(name: str) -> None:
    """pair_up() applies less than the configuration says. one_run() judges the knobs against the
    configuration it was given, so K1 or K2 must notice."""
    original = d36.pair_up

    def damaged(env: Any, lab: Any, cfg: Config, copy_src: Path) -> None:
        if name == "knob-a-not-applied":
            cfg = dataclasses.replace(cfg, txq=None)
        else:
            cfg = dataclasses.replace(cfg, lowat=None)
        original(env, lab, cfg, copy_src)

    d36.pair_up = damaged


def break_copy() -> None:
    def unpatched(private: Path, report: Any) -> Path:
        copy = private / "copy"
        shutil.copytree(
            d36.ROOT / "src", copy / "src", ignore=shutil.ignore_patterns("__pycache__", "*.pyc")
        )
        report.say("  copy of src/ WITHOUT the patch (--break unpatched-copy)")
        return copy / "src"

    d36.make_copy = unpatched


class FakeReport:
    def __init__(self) -> None:
        self.results: list[tuple[str, bool, str]] = []

    def verdict(self, ident: str, ok: bool, text: str) -> None:
        self.results.append((ident, ok, text))

    def say(self, text: str = "") -> None:
        pass


def fake_rec(config: str, rtt: float, *, notsent_max: float = 0.0, sampled: bool = False) -> Any:
    run = {
        "series": "loss",
        "path": "tunnel",
        "loss": 1.0,
        "index": 1,
        "error": "",
        "payload": 1,
        "quiet": 0.0,
        "rtt_mean_ms": rtt,
        "checks": {},
    }
    rec: dict[str, Any] = {"config": config, "round": 1, "sampled": sampled, "run": run}
    if sampled:
        rec["sampler"] = {"notsent_max": notsent_max}
    return rec


def selftest() -> int:
    configs = [d36.CONFIGS[n] for n in ("0", "B32k", "L5000")]
    plan = d36.QUICK
    failures = 0

    def judged(recs: list[Any], ident: str) -> bool:
        report = FakeReport()
        d36.verdicts(type("Env", (), {"report": report})(), recs, configs, plan)  # type: ignore[arg-type]
        return next(ok for name, ok, _ in report.results if name == ident)

    def expect(what: str, got: bool, want: bool) -> None:
        nonlocal failures
        failures += got != want
        print(f"{'ok  ' if got == want else 'WRONG'} {what}: {ident_result(got)}")

    def ident_result(ok: bool) -> str:
        return "PASS" if ok else "FAIL"

    base = [fake_rec("0", r) for r in (900, 1000, 1100)]
    worse = base + [fake_rec("L5000", r) for r in (1500, 1600, 1700)]
    same = base + [fake_rec("L5000", r) for r in (950, 1000, 1150)]
    better = base + [fake_rec("L5000", r) for r in (300, 400, 500)]
    expect("X1, the long queue is worse (expected PASS)", judged(worse, "X1"), True)
    expect("X1, the long queue is the same (expected PASS)", judged(same, "X1"), True)
    expect("X1, the long queue is better (expected FAIL)", judged(better, "X1"), False)

    limit = d36.CONFIGS["B32k"].lowat or 0
    limited = fake_rec("B32k", 0, notsent_max=limit + 1000, sampled=True)
    control = fake_rec("0", 0, notsent_max=300_000, sampled=True)
    over = fake_rec("B32k", 0, notsent_max=limit + d36.RECORD + 1, sampled=True)
    weak = fake_rec("0", 0, notsent_max=limit, sampled=True)
    expect(
        "E1, limit held, control above it (expected PASS)", judged([limited, control], "E1"), True
    )
    expect("E1, the limit was exceeded (expected FAIL)", judged([over, control], "E1"), False)
    expect(
        "E1, the control stayed below the limit too (expected FAIL)",
        judged([limited, weak], "E1"),
        False,
    )
    expect("E1, no sampled run at all (expected FAIL)", judged([fake_rec("0", 0)], "E1"), False)
    print("selftest:", "all as expected" if not failures else f"{failures} WRONG")
    return 1 if failures else 0


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--break", dest="broken", choices=sorted(BREAKS), metavar="NAME")
    parser.add_argument("--out", type=Path)
    parser.add_argument("--selftest", action="store_true")
    args = parser.parse_args()
    if args.selftest:
        return selftest()
    if not args.broken:
        parser.error("--break NAME or --selftest")
    if args.broken == "unpatched-copy":
        break_copy()
    else:
        break_pair_up(args.broken)
    out = args.out or HERE / "runs" / f"break-{args.broken}"
    sys.argv = [
        "d36.py",
        "--quick",
        "--configs",
        "0,A64,B32k",
        "--loss-runs",
        "1",
        "--zero-runs",
        "1",
        "--plain-runs",
        "1",
        "--out",
        str(out),
    ]
    return d36.main()


if __name__ == "__main__":
    sys.exit(main())
