"""What server.py and crosscheck.py share: the report, the log lines of the two programs, a few
helpers. The client script does not import this: it runs on a VM without the repository and has its
own copies of what it needs."""

from __future__ import annotations

import math
import os
import re
import signal
import statistics
import subprocess
import time
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path

# The line that busvpn logs: "2026-12-21 17:53:41,703 INFO session started: ...". The journal prints
# the same line with `-o cat`, and the web server of the LAN host prints its own lines next to it.
STAMP = re.compile(r"^(\d{4}-\d\d-\d\d \d\d:\d\d:\d\d),(\d{3}) (\w+) (.*)$")
COUNTS = r"(\d+) packets?, (\d+) bytes, dropped: ([^;\n]*)"
SUMMARY = re.compile(rf"(?:to|from) \w+: {COUNTS}; (?:to|from) \w+: {COUNTS}")
STARTED = re.compile(r"session started: '([^']*)' from ([^:,]+):(\d+), address (\S+), (\S+) (\S+)")
ENDED = re.compile(r"session of '([^']*)' ended: (.*?)\. (to client: .*)$")
ACCEPTED = re.compile(r"Accepted connection from ([\d.]+), port (\d+)")
WEB = re.compile(r"^([\d.]+) - - \[[^\]]*\] \"(\w+) (\S+)")  # python's http.server access log


def epoch(date: str, millis: str) -> float:
    """The time stamp of a log line as seconds since the epoch (local time, as the programs log)."""
    return datetime.strptime(date, "%Y-%m-%d %H:%M:%S").timestamp() + int(millis) / 1000


@dataclass(frozen=True)
class Traffic:
    """What a program counted for one direction of a session: IPv4 packets and bytes."""

    packets: int
    bytes: int
    dropped: str  # "none", or "not IPv4: 2" and the like

    def text(self) -> str:
        return f"{self.packets} packets, {self.bytes} bytes, dropped: {self.dropped}"


def traffic(text: str) -> tuple[Traffic, Traffic] | None:
    """(first direction, second direction) of a 'to X: ...; from X: ...' summary, or None."""
    found = SUMMARY.search(text)
    if not found:
        return None
    a, b, c, d, e, f = found.groups()
    return Traffic(int(a), int(b), c), Traffic(int(d), int(e), f)


@dataclass
class ServerSession:
    name: str
    address: str
    started: float
    ended: float = 0.0
    why: str = ""
    to_client: Traffic | None = None
    from_client: Traffic | None = None
    cipher: str = ""


def server_sessions(log: str) -> list[ServerSession]:
    """The sessions that the server's log tells of, in the order in which they started. A
    session that has no end line yet has ended == 0."""
    sessions: list[ServerSession] = []
    for line in log.splitlines():
        match = STAMP.match(line)
        if not match:
            continue
        at = epoch(match[1], match[2])
        started = STARTED.search(match[4])
        if started:
            name, address, _, _, version, suite = started.groups()
            sessions.append(ServerSession(name, address, at, cipher=f"{version} {suite}"))
            continue
        ended = ENDED.search(match[4])
        if ended:
            name, why, summary = ended.groups()
            open_ones = [s for s in sessions if s.name == name and not s.ended]
            if open_ones:
                session = open_ones[0]
                session.ended, session.why = at, why
                both = traffic(summary)
                if both:
                    session.to_client, session.from_client = both
    return sessions


def median(values: list[float]) -> float:
    return statistics.median(values) if values else math.nan


def triple(values: list[float], digits: int = 1) -> str:
    """median (smallest to largest), the form of every cell."""
    if not values:
        return "-"
    return f"{median(values):.{digits}f} ({min(values):.{digits}f} to {max(values):.{digits}f})"


def cpu_between(
    samples: list[tuple[float, int, int, int]], t0: float, t1: float, ticks_per_second: int
) -> float | None:
    """CPU seconds that a program used between two times, by interpolating readings that were taken
    about once a second (time, ticks of the program, busy ticks of the VM, all ticks of the VM).
    None if the readings do not cover the time."""
    if len(samples) < 2 or t0 < samples[0][0] - 1 or t1 > samples[-1][0] + 1:
        return None

    def at(t: float) -> float:
        for (ta, ka, *_), (tb, kb, *_) in zip(samples, samples[1:], strict=False):
            if ta <= t <= tb:
                return ka + (kb - ka) * (t - ta) / max(tb - ta, 1e-9)
        return float(samples[0][1] if t < samples[0][0] else samples[-1][1])

    return (at(t1) - at(t0)) / ticks_per_second


class Report:
    """One line per check, PASS or FAIL, printed and kept in a file."""

    def __init__(self, path: Path) -> None:
        self.results: list[tuple[str, bool]] = []
        self._file = path.open("w")

    def say(self, text: str = "") -> None:
        print(text, flush=True)
        self._file.write(text + "\n")
        self._file.flush()

    def progress(self, text: str) -> None:
        self.say(f"{datetime.now():%H:%M:%S}  {text}")

    def verdict(self, ident: str, ok: bool, text: str) -> None:
        self.results.append((ident, ok))
        self.say(f"{'PASS' if ok else 'FAIL'}  {ident:<5} {text}")

    def result(self, started: float, broke: bool = False) -> int:
        """The last line, and the exit code: 0 all passed, 1 a check failed, 2 the run broke."""
        bad = [ident for ident, ok in self.results if not ok]
        seconds = time.monotonic() - started
        self.say()
        if broke:
            self.say(
                f"RESULT: ERROR after {seconds:.0f} s: the run broke ({len(bad)} checks failed)"
            )
        elif bad:
            self.say(
                f"RESULT: FAIL, {len(bad)} of {len(self.results)} checks failed: "
                f"{', '.join(bad)} ({seconds:.0f} s)"
            )
        else:
            self.say(
                f"RESULT: PASS, {len(self.results)} of {len(self.results)} checks ({seconds:.0f} s)"
            )
        self._file.close()
        return 2 if broke else 1 if bad else 0


class Proc:
    """A program that a script started: own session, output in a file, ended on request."""

    def __init__(
        self, name: str, argv: list[str], log: Path, *, stdout: Path | None = None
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
            )
        finally:
            log_file.close()
            if stdout:
                out_file.close()

    @property
    def pid(self) -> int:
        return self._proc.pid

    @property
    def alive(self) -> bool:
        return self._proc.poll() is None

    @property
    def log(self) -> str:
        return self.log_path.read_text(errors="replace")

    def failure(self, headline: str) -> str:
        tail = "\n".join(self.log.splitlines()[-15:])
        return f"{headline}\n--- output of {self.name} ---\n{tail}"

    def wait_for(self, pattern: str, timeout: float) -> re.Match[str]:
        deadline = time.monotonic() + timeout
        while True:
            found = re.search(pattern, self.log, re.MULTILINE)
            if found:
                return found
            if not self.alive:
                raise RuntimeError(self.failure(f"{self.name} ended early"))
            if time.monotonic() >= deadline:
                raise RuntimeError(self.failure(f"{self.name}: no {pattern!r} in {timeout:g} s"))
            time.sleep(0.01)  # until the condition above holds

    def wait(self, timeout: float) -> int:
        try:
            return self._proc.wait(timeout)
        except subprocess.TimeoutExpired:
            self._proc.kill()
            self._proc.wait()
            raise RuntimeError(self.failure(f"{self.name} did not end in {timeout:g} s")) from None

    def stop(self, sig: signal.Signals = signal.SIGINT, timeout: float = 15.0) -> int:
        if self.alive:
            try:
                os.kill(self.pid, sig)
            except ProcessLookupError:
                pass  # ended between the check and the signal
        return self.wait(timeout)

    def kill(self) -> None:
        if self.alive:
            self._proc.send_signal(signal.SIGKILL)
        self._proc.wait()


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


def running(names: tuple[str, ...]) -> set[int]:
    """PIDs of the programs with one of these names (argv[0] or argv[1], for a script)."""
    return {
        pid for pid, argv in processes() if any(Path(arg).name in names for arg in argv[:2] if arg)
    }
