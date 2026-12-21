#!/usr/bin/env python3
"""Does the evidence code clean up after itself, and only after itself? (T20b: F19, F21, F22)

    .venv/bin/python -B evidence/2026-12-21-t20-performance/selftest.py [--out FILE]

The three scripts performance.py, drops.py (T20) and captures.py (T19) and the lab lock of the
integration tests (tests/integration/conftest.py) share one lab. Four properties, each with a
control that runs the code of commit 66e82ba, which had the defect, and must show it. A test that
cannot see the defect would prove nothing.

  LOCK    Another run holds lab/.lock and has a lab with a process in it. A second run that gives up
          waiting for the lock ends as an ERROR, says that it did not check the namespaces, and
          leaves the other lab and its process alone. (Old code: removed that lab.)
  SIGNAL  Two SIGTERM, 0.25 s apart, while the script holds a PKI (and key logs). The script ends,
          and its temporary directory, the namespaces and the processes are gone. (Old code: the
          second signal killed it in the middle of the cleanup.)
  R3, R4  The judgement of the loss series is a function of its numbers. Loss on one side only
          fails. A ping next to iperf3 that lost one request passes, because tun0 drops what
          does not fit while iperf3 fills it (backpressure, by design) and the loss is a result:
          the table shows answered of sent. It fails if no reply came at all (or nothing was
          sent). The idle ping must still be answered in full.

The scripts are run with a shortened lock wait (their LOCK_WAIT, 3 s instead of 120 s) and with a
TMPDIR of their own, so that leftovers show. Exit code 0: all PASS. 1: one failed.
"""

from __future__ import annotations

import argparse
import fcntl
import json
import os
import shutil
import signal
import subprocess
import sys
import tempfile
import threading
import time
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
T19 = ROOT / "evidence" / "2026-12-21-t19-captures"
OLD = "66e82ba"  # the commit before the fixes
sys.path.insert(0, str(ROOT / "tests"))
sys.path.insert(0, str(HERE))
sys.dont_write_bytecode = True

import performance as p  # noqa: E402
import summarize as s  # noqa: E402
from integration.harness import LOCK_FILE, remove_lab, sudo_lab  # noqa: E402

PYTHON = str(ROOT / ".venv" / "bin" / "python")
SCRIPTS = {
    "performance": (HERE, "performance", ["--quick"]),
    "drops": (HERE, "drops", ["--quick"]),
    "captures": (T19, "captures", []),
}
LINES: list[str] = []
FAILED: list[str] = []


def say(text: str = "") -> None:
    print(text, flush=True)
    LINES.append(text)


def verdict(name: str, ok: bool, text: str) -> None:
    if not ok:
        FAILED.append(name)
    say(f"{'PASS' if ok else 'FAIL'}  {name:<28} {text}")


def netns() -> list[str]:
    done = subprocess.run(["ip", "netns", "list"], capture_output=True, text=True, timeout=10)
    return [line.split()[0] for line in done.stdout.splitlines() if line.strip()]


def old_copy(directory: Path, module: str) -> str:
    """The module as it was in commit OLD, written next to the original under another name (its
    paths are relative to its own place). The lock wait of the old code is 120 s in the code."""
    source = subprocess.run(
        ["git", "-C", str(ROOT), "show", f"{OLD}:{(directory / f'{module}.py').relative_to(ROOT)}"],
        capture_output=True,
        text=True,
        check=True,
    ).stdout
    assert source.count("time.monotonic() + 120") == 1
    name = f"old_{module}"
    (directory / f"{name}.py").write_text(
        source.replace("time.monotonic() + 120", "time.monotonic() + 3")
    )
    return name


def runner(directory: Path, module: str, args: list[str], out: Path, wait: bool) -> list[str]:
    """python -c that imports the script as a module and runs its main(), with LOCK_WAIT = 3."""
    argv = [module, *args, "--out", str(out)]
    code = (
        "import sys; sys.dont_write_bytecode = True; "
        f"sys.path.insert(0, {str(directory)!r}); sys.argv = {argv!r}; "
        f"import {module} as m; "
        # drops.py takes its lock with the function of performance.py, and so its LOCK_WAIT
        + (
            "import performance; performance.LOCK_WAIT = 3.0; "
            if wait and module == "drops"
            else ""
        )
        + ("m.LOCK_WAIT = 3.0; " if wait and module != "drops" else "")
        + "sys.exit(m.main())"
    )
    return [PYTHON, "-B", "-c", code]


def wait_for_lab_script() -> None:
    """A script that was killed leaves its `sudo netns-lab.sh down` running; let it end first."""
    deadline = time.monotonic() + 30
    while time.monotonic() < deadline:
        if subprocess.run(["pgrep", "-f", "netns-lab.sh"], capture_output=True).returncode != 0:
            return
        time.sleep(0.2)


def leftovers(tmp: Path) -> list[str]:
    return sorted(path.name for path in tmp.iterdir() if path.name.startswith(("t19-", "t20-")))


# ---- LOCK ----------------------------------------------------------------------------------------


class OtherRun:
    """What another run looks like from outside: it holds the lock and has a lab with a process."""

    def __enter__(self) -> OtherRun:
        remove_lab()
        self.fd = os.open(LOCK_FILE, os.O_RDONLY | os.O_CREAT, 0o644)
        fcntl.flock(self.fd, fcntl.LOCK_EX)
        subprocess.run(sudo_lab("up"), check=True, capture_output=True, stdin=subprocess.DEVNULL)
        self.process = subprocess.Popen(
            [*sudo_lab("exec", "client"), "sleep", "599"],
            stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
        time.sleep(1.0)  # until it runs; the next call fails if it did not
        assert self.process.poll() is None, "the stand-in for the other run did not start"
        return self

    def intact(self) -> tuple[bool, str]:
        names = [name for name in netns() if name.startswith("vl-")]
        alive = self.process.poll() is None
        return len(
            names
        ) == 4 and alive, f"{len(names)} namespaces, its process {'runs' if alive else 'is gone'}"

    def __exit__(self, *exc: object) -> None:
        self.process.terminate()
        remove_lab()
        fcntl.flock(self.fd, fcntl.LOCK_UN)
        os.close(self.fd)


def lock_case(name: str, command: list[str], tmp: Path, old: bool) -> None:
    with OtherRun() as other:
        done = subprocess.run(
            command,
            capture_output=True,
            text=True,
            timeout=120,
            stdin=subprocess.DEVNULL,
            env={**os.environ, "TMPDIR": str(tmp)},
            cwd=ROOT,
        )
        text = done.stdout + done.stderr
        intact, what = other.intact()
        gave_up = "another run has held" in text
        checked = "PASS  C2" in text or "FAIL  C2" in text
    if old:
        verdict(
            f"LOCK control {name}",
            gave_up and not intact,
            f"the old code destroyed the other run's lab ({what}); this is what the test must see",
        )
        return
    problems = []
    if done.returncode == 0:
        problems.append("exit code 0")
    if not gave_up:
        problems.append("no message about the lock")
    if checked:
        problems.append("it judged the namespaces of another run (C2)")
    if not intact:
        problems.append(f"the other lab was damaged: {what}")
    left = leftovers(tmp)
    if left:
        problems.append(f"left in TMPDIR: {left}")
    verdict(
        f"LOCK {name}",
        not problems,
        f"exit code {done.returncode}, gave up waiting for the lock, left the other lab alone "
        f"({what})"
        if not problems
        else "; ".join(problems),
    )


def pytest_command(old: bool) -> list[str]:
    """pytest with the lock wait set to 3 s. For the control the fixture is the old source, put
    in place as the module that pytest would import."""
    ident = (
        "tests/integration/test_encryption.py::"
        "test_the_marker_detector_sees_a_marker_outside_the_tunnel"
    )
    prepare = (
        "import sys, types, subprocess; sys.dont_write_bytecode = True; "
        f"sys.path.insert(0, {str(ROOT / 'tests')!r}); import integration; "
    )
    if old:
        prepare += (
            "src = subprocess.run(['git', '-C', "
            f"{str(ROOT)!r}, 'show', '{OLD}:tests/integration/conftest.py'], capture_output=True, "
            "text=True, check=True).stdout; "
            "m = types.ModuleType('integration.conftest'); m.__package__ = 'integration'; "
            f"m.__file__ = {str(ROOT / 'tests' / 'integration' / 'conftest.py')!r}; "
            "exec(compile(src, m.__file__, 'exec'), m.__dict__); "
            "sys.modules['integration.conftest'] = m; "
        )
    else:
        prepare += "import integration.conftest as m; "
    code = (
        prepare
        + "m.LOCK_WAIT = 3.0; import pytest; "
        + f"sys.exit(pytest.main(['-q', '-p', 'no:cacheprovider', {ident!r}]))"
    )
    return [PYTHON, "-B", "-c", code]


# ---- SIGNAL --------------------------------------------------------------------------------------


def signal_case(
    name: str, command: list[str], tmp: Path, ready: str, settle: float, old: bool, when: str
) -> None:
    """Start the script, wait for `ready` in its output (and, for the key logs, until one exists),
    then send two SIGTERM. `when` is the second one: "0.25 s" after the first, or "in the
    cleanup", 0.15 s after the script has printed that the run broke (its cleanup follows at
    once). The second way hits the cleanup every time, so the control is not a matter of luck."""
    remove_lab()
    child = subprocess.Popen(
        command,
        stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        text=True,
        env={**os.environ, "TMPDIR": str(tmp)},
        cwd=ROOT,
    )
    lines: list[str] = []
    threading.Thread(target=lambda: lines.extend(child.stdout or []), daemon=True).start()
    started = time.monotonic()
    try:
        if ready == "keylog":  # captures.py: wait until a key log exists in its private directory
            while not list(tmp.glob("t19-*/keylog-*.txt")) and child.poll() is None:
                if time.monotonic() - started > 90:
                    break
                time.sleep(0.05)
        else:
            while not any(ready in line for line in lines):
                if child.poll() is not None or time.monotonic() - started > 90:
                    break
                time.sleep(0.1)
            time.sleep(settle)
        keys = len(list(tmp.glob("t19-*/keylog-*.txt")))
        first = child.poll() is None
        if first:
            os.kill(child.pid, signal.SIGTERM)
            if when == "0.25 s":
                time.sleep(0.25)
            else:
                waited = time.monotonic()
                while (
                    not any("ERROR  the run broke" in line for line in lines)
                    and child.poll() is None
                    and time.monotonic() - waited < 30
                ):
                    time.sleep(0.01)
                time.sleep(0.15)
            if child.poll() is None:
                os.kill(child.pid, signal.SIGTERM)
        try:
            code = child.wait(timeout=120)
        except subprocess.TimeoutExpired:
            child.kill()
            code = child.wait()
    finally:
        time.sleep(0.2)
        wait_for_lab_script()
    text = "".join(lines)
    left = leftovers(tmp)
    names = netns()
    still = subprocess.run(["pgrep", "-f", str(tmp)], capture_output=True, text=True).stdout.split()
    state = (
        f"second signal {when} after the first; exit code {code}, left in TMPDIR "
        f"{left or 'nothing'}, namespaces {names or 'none'}, key logs at the signal: {keys}"
    )
    if old:
        broken = bool(left) or bool(names)
        verdict(
            f"SIGNAL control {name}", first and broken, f"the old code left things behind: {state}"
        )
    else:
        problems = []
        if not first:
            problems.append("the script had ended before the signal")
        if code != 2:
            problems.append(f"exit code {code}, not 2")
        if "KeyboardInterrupt" not in text:
            problems.append("no ERROR line that names the interrupt")
        if left or names or still:
            problems.append(f"left behind: {left} {names} {still}")
        verdict(
            f"SIGNAL {name} ({when})",
            not problems,
            state if not problems else "; ".join(problems) + " " + state,
        )
    shutil.rmtree(tmp, ignore_errors=True)
    tmp.mkdir()
    remove_lab()


# ---- R3 and R4 -----------------------------------------------------------------------------------


def judgement_cases() -> None:
    def netem(c0: tuple[int, int], s0: tuple[int, int]) -> dict[str, int]:
        packets = c0[0] + s0[0]
        drops = c0[1] + s0[1]
        return {
            "bytes": 10**9,
            "packets": packets,
            "drops": drops,
            "c0_packets": c0[0],
            "c0_drops": c0[1],
            "s0_packets": s0[0],
            "s0_drops": s0[1],
        }

    # 1 %: 10000 packets each way
    cases = {
        "both sides at 1 %": (1.0, netem((9900, 100), (9900, 100)), False),
        "both sides at 0.8 %": (1.0, netem((9920, 80), (9920, 80)), False),
        "loss towards the client only": (1.0, netem((9900, 100), (10000, 0)), True),
        "loss towards the server only": (1.0, netem((10000, 0), (9900, 100)), True),
        "one side twice the setting": (1.0, netem((9900, 100), (9800, 200)), True),
        "0 % and nothing dropped": (0.0, netem((10000, 0), (10000, 0)), False),
        "0 % and one side drops": (0.0, netem((10000, 0), (9990, 10)), True),
    }
    for name, (loss, stats, must_fail) in cases.items():
        text = p.loss_took_effect(loss, stats, 1000)
        verdict(
            f"R3 {name}",
            bool(text) == must_fail,
            f"the check says {text!r}" if text else "the check says nothing (passes)",
        )
    # The control: the rule of commit 66e82ba (the sum of both qdiscs within a factor of 3 of the
    # setting) accepts loss on one side only, which is why it had to change.
    one_side = netem((9900, 100), (10000, 0))
    overall = 100 * one_side["drops"] / (one_side["packets"] + one_side["drops"])
    verdict(
        "R3 control: the old rule",
        1.0 / 3 <= overall <= 1.0 * 3,
        f"loss on one side only gives {overall:.2f} % of all packets at a setting of 1 %: "
        "inside a factor of 3, so the old rule passed it",
    )
    summary = {"min": 1.0, "avg": 2.0, "max": 3.0, "mdev": 0.5}
    loaded = {
        "40/40": (40, 40, summary, False),
        "39/40 (a lost request is a result)": (40, 39, summary, False),
        "1/40": (40, 1, summary, False),
        "0/40 (no reply at all)": (40, 0, {}, True),
        "0/0 (nothing sent)": (0, 0, {}, True),
        "replies but no summary line": (40, 39, {}, True),
    }
    for name, (sent, received, stats, must_fail) in loaded.items():
        run = p.PingRun("loaded", "tunnel", 1, sent=sent, received=received, summary=stats)
        text = p.no_reply_at_all(run)
        verdict(
            f"R4 loaded ping {name}",
            bool(text) == must_fail,
            f"the check says {text!r}" if text else "the check says nothing (passes)",
        )
    # The control: the rule of commit d617f09 (unanswered(), every request answered) failed the
    # loaded ping with one lost request, and that is what the change removes.
    one_lost = p.PingRun("loaded", "tunnel", 1, sent=40, received=39, summary=summary)
    verdict(
        "R4 control: the old rule",
        bool(p.unanswered(one_lost)),
        f"for 39/40 it said {p.unanswered(one_lost)!r}, so it failed a run that lost one request",
    )
    # The idle ping keeps its strict rule: every request answered.
    for sent, received, must_fail in ((100, 100, False), (100, 99, True), (100, 0, True)):
        text = p.unanswered(p.PingRun("idle", "tunnel", 1, sent=sent, received=received))
        verdict(
            f"R4 idle ping {received}/{sent}",
            bool(text) == must_fail,
            f"the check says {text!r}" if text else "the check says nothing (passes)",
        )
    # The lost share must reach the table, also from a run that got no reply at all: the figure
    # is computed over every ping and not over those that have a summary line.
    data = json.loads((HERE / "runs" / "full" / "runs.json").read_text())
    tunnel = [x for x in data["ping"] if x["series"] == "loaded" and x["path"] == "tunnel"]
    tunnel[0]["received"] = tunnel[0]["sent"] - 4
    tunnel[1].update(received=0, summary={}, rtts=[])
    sent = sum(x["sent"] for x in tunnel)
    lost = 4 + tunnel[1]["sent"]
    cells = [
        line for line in s.summary_text(data).splitlines() if line.startswith("| loaded | tunnel")
    ]
    wanted = f"{sent - lost} of {sent} ({100 * lost / sent:.1f} % lost)"
    verdict(
        "R4 the table reports the loss",
        len(cells) == 1 and wanted in cells[0],
        f"the loaded tunnel row says {cells[0].split('|')[-2].strip()!r}"
        if cells
        else "no loaded tunnel row",
    )


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--out", type=Path, default=HERE / "runs" / "selftest.txt")
    parser.add_argument(
        "--only", nargs="+", choices=["judgement", "lock", "signal"], help="not all of the groups"
    )
    args = parser.parse_args()
    scratch = Path(tempfile.mkdtemp(prefix="selftest-"))
    say(f"selftest of the evidence code, {time.strftime('%Y-%m-%dT%H:%M:%S%z')}")
    head = subprocess.run(
        ["git", "-C", str(ROOT), "rev-parse", "--short", "HEAD"], capture_output=True, text=True
    ).stdout.strip()
    say(f"commit {head}; the controls run the code of commit {OLD}")
    say()
    tmp = scratch / "tmp"
    tmp.mkdir()
    copies: list[Path] = []
    groups = args.only or ["judgement", "lock", "signal"]
    try:
        if "judgement" in groups:
            judgement_cases()
            say()
        for old in (False, True) if "lock" in groups else ():
            for name, (directory, module, argv) in SCRIPTS.items():
                if old and name == "drops":
                    continue  # the old drops.py has no lock of its own: it used performance's
                target = module
                if old:
                    target = old_copy(directory, module)
                    copies.append(directory / f"{target}.py")
                command = runner(
                    directory, target, argv, scratch / f"out-{name}-{old}", wait=not old
                )
                lock_case(name, command, tmp, old)
            command = pytest_command(old)
            lock_case("pytest lab_lock", command, tmp, old)
        say()
        for old in (False, True) if "signal" in groups else ():
            for name, (directory, module, argv) in SCRIPTS.items():
                if old and name == "drops":
                    continue
                target = module
                if old:
                    target = old_copy(directory, module)
                    copies.append(directory / f"{target}.py")
                ready, settle = {
                    "captures": ("keylog", 0.0),
                    "performance": ("PASS  L1", 4.0),
                    "drops": ("1. Drop counters", 4.0),
                }[name]
                for when in ("in the cleanup",) if old else ("0.25 s", "in the cleanup"):
                    command = runner(
                        directory,
                        target,
                        argv,
                        scratch / f"out-{name}-{old}-{when[:2]}",
                        wait=False,
                    )
                    signal_case(name, command, tmp, ready, settle, old, when)
    finally:
        for path in copies:
            path.unlink(missing_ok=True)
        shutil.rmtree(scratch, ignore_errors=True)
        remove_lab()
    left = netns()
    say()
    say(f"namespaces left: {left or 'none'}")
    say(f"RESULT: {'FAIL: ' + ', '.join(FAILED) if FAILED else 'PASS, all cases'}")
    args.out.parent.mkdir(parents=True, exist_ok=True)
    args.out.write_text("\n".join(LINES) + "\n")
    return 1 if FAILED or left else 0


if __name__ == "__main__":
    sys.exit(main())
