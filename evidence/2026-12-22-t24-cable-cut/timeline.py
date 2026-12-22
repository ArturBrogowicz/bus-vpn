"""Timeline and restore-time model of the cable-cut test of 2026-12-22 (T24).

Reads only the files in raw/ next to this script and prints every number that README.md quotes.
Nothing here measures anything: it subtracts timestamps, counts lines and applies the constants of
the code. Every check prints PASS or FAIL, and the exit code is 1 if one fails.

    python3 -I -B timeline.py > timeline.txt
"""

import re
import sys
from collections.abc import Callable
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta, timezone
from pathlib import Path

RAW = Path(__file__).resolve().parent / "raw"

# Constants of the code under test (file:line at the commit named in README.md).
DEAD_AFTER = 15.0  # src/busvpn/session.py:28
CONNECT_TIMEOUT = 10.0  # src/busvpn/client.py:87
RETRY_FIRST = 1.0  # src/busvpn/client.py:92
RETRY_LONGEST = 30.0  # src/busvpn/client.py:93
# Linux sends the first SYN again after 1 s and doubles the wait: 1 s, 3 s, 7 s after the first
# one. This is what the kernel does (initial RTO of 1 s), not a value of this project, and it
# was not observed in this test.
SYN_OFFSETS = (1.0, 3.0, 7.0)
CET = timezone(timedelta(hours=1))

Line = tuple[datetime, str, str]  # time, level, text
failures = 0


def check(label: str, ok: bool) -> None:
    global failures
    print(f"  {'PASS' if ok else 'FAIL'}  {label}")
    if not ok:
        failures += 1


def seconds(later: datetime, earlier: datetime) -> float:
    return (later - earlier).total_seconds()


def clock(moment: datetime) -> str:
    """Hours to milliseconds, rounded (NetworkManager gives 0.1 ms)."""
    return (moment + timedelta(microseconds=500)).strftime("%H:%M:%S.%f")[:-3]


def app_lines(path: Path) -> list[Line]:
    """The lines of the VPN program. The ^C of a terminal may stand in front of a line, and the
    journal puts its own prefix there, so the pattern is not anchored."""
    pattern = re.compile(r"(\d{4}-\d\d-\d\d \d\d:\d\d:\d\d,\d{3}) (INFO|WARNING|ERROR) (.*)$")
    found = []
    for line in path.read_text().splitlines():
        if match := pattern.search(line):
            when = datetime.strptime(match[1].replace(",", "."), "%Y-%m-%d %H:%M:%S.%f")
            found.append((when, match[2], match[3]))
    return found


def first(lines: list[Line], start: str, after: datetime | None = None) -> tuple[datetime, str]:
    for moment, _, text in lines:
        if text.startswith(start) and (after is None or moment > after):
            return moment, text
    raise SystemExit(f"no line that starts with {start!r}")


def network_manager(path: Path) -> list[tuple[datetime, str]]:
    """The lines of NetworkManager, timed by its own epoch field (0.1 ms). The clock time of the
    journal prefix must agree with it, or the file was altered."""
    pattern = re.compile(
        r"^Dec 22 (\d\d:\d\d:\d\d) \S+ NetworkManager\[\d+\]: <info>  \[(\d+)\.(\d+)\] (.*)$"
    )
    found = []
    for line in path.read_text().splitlines():
        if match := pattern.match(line):
            whole = datetime.fromtimestamp(int(match[2]), UTC).astimezone(CET).replace(tzinfo=None)
            if whole.strftime("%H:%M:%S") != match[1]:
                raise SystemExit(f"prefix and epoch disagree: {line}")
            found.append((whole + timedelta(seconds=float(f"0.{match[3]}")), match[4]))
    return found


def counters(text: str, to: str, back: str) -> list[str]:
    """Packets and bytes of the two directions of a session line: [to p, to b, back p, back b]."""
    pattern = rf"{to}: (\d+) packets, (\d+) bytes.*{back}: (\d+) packets, (\d+) bytes"
    match = re.search(pattern, text)
    if match is None:
        raise SystemExit(f"no counters in {text!r}")
    return list(match.groups())


@dataclass(frozen=True)
class Attempt:
    number: int
    start: float  # seconds since T0
    end: float


def schedule(durations: list[float], count: int) -> list[Attempt]:
    """The attempts as the code makes them: pause, attempt, pause ... The pauses double up to
    RETRY_LONGEST. The first attempts last as long as they did in the test, the others
    CONNECT_TIMEOUT (the assumption: the address is still missing)."""
    moment, pause, attempts = DEAD_AFTER, RETRY_FIRST, []
    for number in range(1, count + 1):
        start = moment + pause
        end = start + (durations[number - 1] if number <= len(durations) else CONNECT_TIMEOUT)
        attempts.append(Attempt(number, start, end))
        moment, pause = end, min(pause * 2, RETRY_LONGEST)
    return attempts


def outcome(restore: float, attempts: list[Attempt]) -> tuple[str, float | None, float | None]:
    """Where the restore falls, and when the client is connected again (seconds since T0).
    (a): the attempt that is running fails at its time-out. (b): the next SYN that the kernel
    sends after the restore gets through. Outside an attempt both are the same."""
    if restore < DEAD_AFTER:
        return "before the silence limit", None, None
    for attempt in attempts:
        if restore <= attempt.start:
            return f"pause before attempt {attempt.number}", attempt.start, attempt.start
        if restore < attempt.end:
            later = attempts[attempt.number].start
            syn = [attempt.start + o for o in SYN_OFFSETS if attempt.start + o > restore]
            return f"INSIDE attempt {attempt.number}", later, syn[0] if syn else later
    raise SystemExit("restore is after the last attempt of the schedule")


def main() -> None:
    client = app_lines(RAW / "client-terminal1.txt")
    server = app_lines(RAW / "server-journal.txt")
    nm = network_manager(RAW / "client-terminal3.txt")
    ping = (RAW / "client-terminal2.txt").read_text()

    # --- 1. anchors --------------------------------------------------------------------------
    lost, _ = first(client, "the connection ended: connection lost")
    t0 = lost - timedelta(seconds=DEAD_AFTER)
    srv_end, _ = first(server, "session of 'bus-client' ended: connection lost")
    login1, _ = first(client, "connected to 192.168.56.10")
    srv_login1, _ = first(server, "session started")

    def at(label: str, moment: datetime) -> None:
        print(f"  {label:<46}{clock(moment)}  t = {seconds(moment, t0):8.3f} s")

    print("T24 cable cut of 2026-12-22, computed from raw/. Clocks: the client VM for the client")
    print("and NetworkManager lines, the server VM for the server lines. t: seconds since T0.\n")
    print("1. Anchors")
    at("client: connection lost (D)", lost)
    at("T0 = D - 15 s: last frame, from the server", t0)
    at("server: session ended, same cause", srv_end)
    at("server: D - 15 s, last frame from client", srv_end - timedelta(seconds=DEAD_AFTER))
    print(f"  server minus client at D: {seconds(srv_end, lost) * 1000:+.0f} ms")
    print(f"  session 1 started: server {clock(srv_login1)}, client {clock(login1)}")
    print(
        f"  session 1 length: client {seconds(lost, login1):.3f} s, "
        f"server {seconds(srv_end, srv_login1):.3f} s (both logs say 1 min 22 s)"
    )
    check("client and server detect the silence within 5 ms", abs(seconds(srv_end, lost)) < 0.005)
    lengths = {round(seconds(lost, login1)), round(seconds(srv_end, srv_login1))}
    check("both ends say that session 1 lasted 82 s (rounded)", lengths == {82})

    # --- 2. NetworkManager -------------------------------------------------------------------
    def nm_at(text: str) -> datetime:
        """The first line of enp0s8 with this text (tun0 has the same state names at 12:01:03)."""
        return next(moment for moment, line in nm if "device (enp0s8)" in line and text in line)

    carrier_lost = nm_at("activated -> unavailable (reason 'carrier-changed'")
    carrier_back = nm_at("carrier: link connected")
    ip_checked = nm_at("ip-config -> ip-check")
    print("\n2. NetworkManager (client-terminal3.txt)")
    at("enp0s8 activated -> unavailable (carrier)", carrier_lost)
    at("enp0s8 carrier: link connected", carrier_back)
    at("config -> ip-config", nm_at("config -> ip-config"))
    at("ip-config -> ip-check (address is set)", ip_checked)
    at("secondaries -> activated", nm_at("secondaries -> activated"))
    print(f"  carrier down (NetworkManager's view): {seconds(carrier_back, carrier_lost):.3f} s")
    print(f"  carrier up to ip-check: {seconds(ip_checked, carrier_back):.3f} s")
    gap = seconds(carrier_lost, t0)
    print(
        f"  T0 to the carrier change: {gap:.3f} s; minus 6 s carrier-wait-timeout: {gap - 6:.3f} s"
    )

    # --- 3. attempts -------------------------------------------------------------------------
    print("\n3. Attempts of the client (client-terminal1.txt)")
    print("  start = time of 'next attempt in X s' + X (computed); end = 'attempt N failed'")
    waits = [(m, float(t.split()[3])) for m, _, t in client if t.startswith("next attempt in")]
    fails = [m for m, _, t in client if t.startswith("attempt ") and " failed: " in t]
    durations: list[float] = []
    for number, ((asked, pause), failed) in enumerate(zip(waits, fails, strict=False), start=1):
        start = asked + timedelta(seconds=pause)
        durations.append(seconds(failed, start))
        print(f"  attempt {number}: pause {pause:g} s, lasted {durations[-1]:.3f} s")
        at("    start (computed)", start)
        at("    failed", failed)
    asked, pause = waits[len(fails)]
    start5 = asked + timedelta(seconds=pause)
    thrown_at, thrown_text = next(
        (m, t) for m, _, t in client if t.endswith("were thrown away that waited for the tunnel")
    )
    again_at, again_text = first(client, "connected again after")
    srv_login2, _ = first(server, "session started", srv_login1)
    print(f"  attempt {len(fails) + 1}: pause {pause:g} s")
    at("    start (computed)", start5)
    at("    server logs session started", srv_login2)
    at("    client logs packets thrown away", thrown_at)
    at("    client logs connected again", again_at)
    print(f"    login finished within {seconds(thrown_at, start5) * 1000:.0f} ms of the start")
    reported = int(again_text.split()[3])
    print(
        f"  'connected again after {reported} s': connection lost to connected again = "
        f"{seconds(again_at, lost):.3f} s"
    )
    check(
        "four failed attempts, each 10.0 s to 10.1 s (CONNECT_TIMEOUT 10.0 s)",
        len(fails) == 4 and all(10.0 <= d < 10.1 for d in durations),
    )
    check("the pauses are 1, 2, 4, 8, 16 s", [p for _, p in waits] == [1.0, 2.0, 4.0, 8.0, 16.0])
    check("N counts from 'connection lost' (rounded)", reported == round(seconds(again_at, lost)))
    check("N does not count from T0", reported != round(seconds(again_at, t0)))

    # --- 4. pings and counters ---------------------------------------------------------------
    answered = [int(n) for n in re.findall(r"icmp_seq=(\d+) ttl=", ping)]
    silent = [int(n) for n in re.findall(r"no answer yet for icmp_seq=(\d+)", ping)]
    summary = re.search(r"(\d+) packets transmitted, (\d+) received", ping)
    if summary is None:
        raise SystemExit("no summary line in client-terminal2.txt")
    gap_seqs = [n for n in silent if n < 144]
    print("\n4. Pings (client-terminal2.txt)")
    print(
        f"  replies {len(answered)}; no answer yet: seq {gap_seqs[0]}-{gap_seqs[-1]} "
        f"({len(gap_seqs)} pings) and seq {[n for n in silent if n > 143]}"
    )
    print(f"  ping's summary: {summary[1]} transmitted, {summary[2]} received")
    check(
        "last reply before the gap is 16, first after it 100",
        max(n for n in answered if n < 50) == 16 and min(n for n in answered if n > 50) == 100,
    )
    check("83 pings without reply, seq 17-99, none answered", gap_seqs == list(range(17, 100)))
    check("60 replies, as ping says", len(answered) == 60 == int(summary[2]))

    c1 = counters(first(client, "session ended")[1], "to server", "from server")
    s1 = counters(first(server, "session of 'bus-client' ended")[1], "to client", "from client")
    c2_at, c2_text = first(client, "session ended", lost)
    c2 = counters(c2_text, "to server", "from server")
    s2_text = first(server, "session of 'bus-client' ended: the client")[1]
    s2 = counters(s2_text, "to client", "from client")
    into_dead = int(c1[0]) - int(s1[2])
    thrown = int(thrown_text.split()[0])
    print("\n5. Counters (packets, bytes)")
    print(f"  session 1 client: to server {c1[0]}, {c1[1]}; from server {c1[2]}, {c1[3]}")
    print(f"  session 1 server: to client {s1[0]}, {s1[1]}; from client {s1[2]}, {s1[3]}")
    print(f"  session 2 client: to server {c2[0]}, {c2[1]}; from server {c2[2]}, {c2[3]}")
    print(f"  session 2 server: to client {s2[0]}, {s2[1]}; from client {s2[2]}, {s2[3]}")
    print(f"  the client sent {c1[0]}, the server received {s1[2]}: {into_dead} into the dead one")
    print(f"  thrown away from the queue of tun0: {thrown}")
    print(f"  {into_dead} + {thrown} = {into_dead + thrown}; pings without reply: {len(gap_seqs)}")
    sizes = [(c[k], c[k + 1]) for c in (c1, s1, c2, s2) for k in (0, 2)]
    check(
        "every counted packet is 84 bytes (ping's echo)",
        all(int(b) == 84 * int(p) for p, b in sizes),
    )
    check("session 2: 44 packets each way at both ends", {c2[0], c2[2], s2[0], s2[2]} == {"44"})
    check(
        "session 1: server received 23 and sent 23, client got 23", s1[0] == s1[2] == c1[2] == "23"
    )
    check("14 into the dead connection + 69 thrown away = 83 unanswered", into_dead + thrown == 83)
    check("replies 100-143 are the 44 of session 2", len([n for n in answered if n >= 100]) == 44)
    at("client stopped by ^C (session 2 ended)", c2_at)
    at("client: closed TUN device tun0", first(client, "closed TUN device")[0])
    at("server: session 2 ended", first(server, "session of 'bus-client' ended: the client")[0])

    # --- 6. ping is not a clock --------------------------------------------------------------
    print("\n6. Ping spacing")
    low = seconds(thrown_at, t0) / 84
    high = seconds(c2_at, thrown_at) / 43
    print(
        f"  probes 16 to 100 (84 gaps) took more than {seconds(thrown_at, t0):.3f} s: "
        f"average gap above {low:.4f} s"
    )
    print(
        f"  probes 100 to 143 (43 gaps) took less than {seconds(c2_at, thrown_at):.3f} s: "
        f"average gap below {high:.4f} s"
    )
    check("the two stretches cannot have one spacing, so seq x 1 s is no time", low > high)

    # --- 7. the model ------------------------------------------------------------------------
    attempts = schedule(durations, 7)
    syns = ", ".join(f"{o:g}" for o in SYN_OFFSETS)
    print("\n7. Model: when the client is connected again, as a function of the restore")
    print("  R = the moment the address and the route of enp0s8 are back, seconds since T0.")
    print("  Attempts 1-4 last as long as in the test, later ones CONNECT_TIMEOUT. An attempt that")
    print(
        "  starts while the address is missing lasts the whole time-out (assumption, seen 4 of 4)."
    )
    print("  (a) the attempt running at R fails at its time-out. (b) the next SYN that the kernel")
    print(f"  sends after R gets through (SYN at start + {syns} s).")
    print("  Computed from the code and one observed run, not measured for each value.\n")
    for attempt in attempts:
        print(f"  attempt {attempt.number}: t = {attempt.start:7.3f} to {attempt.end:7.3f}")
    observed = seconds(again_at, t0)
    print(
        f"  observed: attempt 5 started at t = {seconds(start5, t0):.3f}, "
        f"connected again at t = {observed:.3f}"
    )
    check(
        "the schedule gives the observed start of attempt 5 (1 ms)",
        abs(attempts[4].start - seconds(start5, t0)) < 0.001,
    )
    r_observed = seconds(ip_checked, t0)
    modelled = outcome(r_observed, attempts)[1]
    check(
        "the model gives the observed reconnect for the observed R (20 ms)",
        modelled is not None and abs(modelled - observed) < 0.02,
    )

    rows = [10, 14, 15, 16, 17, 20, 23, 25, 26, 27, 28, 30, 38, 40, 42, 44, 52, 55, 60, 62]
    rows += [70, 71, 80, r_observed, 86, 88, 90]
    print("\n  | R (s) | where R falls | (a) at | (a) after R | (a) N | (b) at | (b) after R |")
    print("  | -: | :- | -: | -: | -: | -: | -: |")
    for restore in rows:
        where, a, b = outcome(restore, attempts)
        if a is None or b is None:
            print(f"  | {restore:.1f} | {where} | not modelled | | | | |")
        else:
            print(
                f"  | {restore:.1f} | {where} | {a:.1f} | {a - restore:.1f} | {a - DEAD_AFTER:.0f} "
                f"| {b:.1f} | {b - restore:.1f} |"
            )

    def worst(pick: Callable[[float], float | None], low_r: float, high_r: float) -> float:
        grid = [low_r + step / 100 for step in range(round((high_r - low_r) * 100) + 1)]
        return max((pick(r) or 0) - r for r in grid)

    def pick_a(r: float) -> float | None:
        return outcome(r, attempts)[1]

    def pick_b(r: float) -> float | None:
        return outcome(r, attempts)[2]

    print(
        f"\n  longest wait after R, R from 15 to 90 s: (a) {worst(pick_a, 15, 90):.1f} s, "
        f"(b) {worst(pick_b, 15, 90):.1f} s"
    )
    print(
        f"  R from 16.1 to 26.0 (inside attempt 1): (a) connected at {attempts[1].start:.1f} s, "
        f"wait {attempts[1].start - 26.0:.1f} to {worst(pick_a, 16.1, 26.0):.1f} s"
    )

    print(f"\n{failures} checks failed" if failures else "\nall checks passed")
    sys.exit(1 if failures else 0)


if __name__ == "__main__":
    main()
