# T17b: hostile input after the login, a flood against a slow client, the order in server-net.sh

Result of 2026-12-21. Namespace lab on the server VM, not two machines.

- Commit: `ac8caea` plus the uncommitted files `tests/unit/hostile_stream.py`,
  `tests/integration/flood.py`, `test_flood.py`, `test_gateway_order.py` (new),
  `tests/unit/test_server.py`, `test_client.py` (a new section at the end of each),
  `tests/integration/harness.py` (`Lab.flood`, `Lab.delay`), `tools.py` (`ping_rtt`) and this directory.
  `src/`, `deploy/`, `lab/`, `scripts/`, `docs/` are untouched.
- Environment: Debian 13 (trixie), kernel 6.12.122, 2 CPUs, Python 3.13.5, pytest 9.2.0,
  hypothesis 6.177.1, python-pytun 2.4.2. Programs run as root inside `vl-client`, `vl-wan`,
  `vl-server`, `vl-lan`; pytest runs as a normal user. The delay is `tc qdisc add dev eth0 root netem
  delay 40ms` in `vl-client` and the same on `c0` in `vl-wan`.
- No TLS key log was written. No capture was made. Nothing here contains key material (checked
  with grep over this directory).

## What the new tests prove

| Test | Proves |
| :- | :- |
| `tests/unit/test_server.py::test_frames_of_any_kind_after_the_login_write_nothing_forbidden_and_do_not_stop_the_server` | After a real login of client1 at the real `Server` (fake TUN), any stream of frames of any type (hypothesis, 100 examples) leaves nothing but allowed packets on the TUN device, ends the session as the reference says (CLOSE PROTOCOL_ERROR for a violation, silence for the client's own CLOSE, session open otherwise), logs no error, and afterwards client2 logs in and its packet reaches the device. Both kinds of violation are required in every run: one the decoder refuses (`violation-framing`) and a well-formed second WELCOME that only the link refuses (`violation-welcome`, see the follow-up below). |
| `tests/unit/test_server.py::test_arbitrary_bytes_after_the_login_write_nothing_forbidden_and_do_not_stop_the_server` | The same for raw bytes: noise, typed noise, valid streams cut at any byte and valid streams with one to three bytes replaced. |
| `tests/unit/test_client.py::test_frames_of_any_kind_after_the_login_write_nothing_forbidden_and_end_it_with_a_reason` | The real `Client` against a scripted server after a valid WELCOME: nothing that the inbound rule refuses reaches its TUN, the client ends only through `LinkClosed` or the defined signal path, a protocol violation (of both kinds, as above) or a final CLOSE is final (D32, no "next attempt"), SHUTDOWN is not, and the device is closed. |
| `tests/unit/test_client.py::test_arbitrary_bytes_after_the_login_write_nothing_forbidden_and_end_it_with_a_reason` | The same for raw bytes, including a connection that ends in the middle of a frame (not final, "connection lost"). |
| `tests/integration/test_flood.py::test_a_real_client_on_a_slow_line_logs_in_every_time_during_a_flood_from_one_address` | F6/F8: during a silent flood of about 140 connections per second from one other address, with a real client on a line of about 80 ms RTT, 3 of 3 logins succeed, each within baseline + 2.4 s. The controls prove that the flood fills the places and that the line is slow. |
| `tests/integration/test_gateway_order.py::test_an_up_whose_rules_cannot_be_loaded_leaves_forwarding_as_it_was` | F7: `up` whose rules cannot be loaded exits non-zero and forwarding is still 0 and the table is not loaded. |
| `tests/integration/test_gateway_order.py::test_a_down_whose_table_cannot_be_deleted_has_put_forwarding_back_first[0|1]` | F7: `down` whose table cannot be deleted exits non-zero and forwarding is already back at the value from before `up` (0 and 1). |
| `tests/integration/test_gateway_order.py::test_a_down_that_stops_right_after_the_table_is_gone_leaves_forwarding_off` | F7: a `down` that stops right after the deletion leaves forwarding off. |

Every one of them has a control in the test itself (the same call without the injected failure
succeeds; a second `down` is harmless; the property tests count what they saw and fail when a
kind of ending or the packets never occurred: `Seen` in `hostile_stream.py`).

How the `nft` failure is injected without changing the script: `server-net.sh` sets its own
`PATH`, so a shim in `PATH` is never found. An exported bash function does win over the lookup:
`env 'BASH_FUNC_nft%%=() { case " $* " in *" -f "*) echo "nft: injected failure" >&2; return 1;;
esac; command nft "$@"; }' deploy/server-net.sh up`. The "stops right after" variant runs the real
`nft` and then returns 1.

The oracle of the property tests is `hostile_stream.reference()`. It cuts frames with
`test_framing.reference_decode` (plain numbers) and applies `PacketRule.check` of
`busvpn.packets`; every packet that reached a device is checked once more with
`test_packets.explain_acceptance` (plain arithmetic), so a wrong rule in `packets.py` would not
hide behind itself.

## Commands and results

| Command | Result | Raw output |
| :- | :- | :- |
| `.venv/bin/ruff check . && .venv/bin/ruff format --check . && .venv/bin/mypy src` | clean: "All checks passed!", "67 files already formatted", "no issues found in 13 source files" | (console) |
| complete suite in four chunks (a command of more than 180 s is moved to the background by the tool) | 975 unit + 25 + 17 + 21 integration = **1038 passed**; 92.3 + 89.2 + 87.7 + 123.7 = 392.9 s (T17a: 1029 tests, 366 s) | `runs/full-unit.txt`, `full-integration-a.txt`, `-b.txt`, `-c.txt` |
| `.venv/bin/pytest -q tests/unit/test_server.py` five times in a row | 69 passed each time: 31.07, 31.06, 30.78, 31.29, 30.93 s | `runs/unit-server-run1.txt` to `-run5.txt` |
| `.venv/bin/pytest -q tests/unit/test_client.py` five times in a row | 157 passed each time: 55.74, 55.79, 55.53, 54.75, 55.31 s | `runs/unit-client-run1.txt` to `-run5.txt` |
| `.venv/bin/pytest -q tests/integration/test_gateway_order.py tests/integration/test_flood.py -rP` five times in a row | 5 passed each time: 12.53, 12.55, 12.63, 12.69, 12.64 s | `runs/lab-new-run1.txt` to `-run5.txt` |
| the four property tests with `--hypothesis-seed` 0, 7, 42, 1234, 99999, 314159 | 4 passed each time, about 20 s | `runs/unit-property-seed*.txt` |
| the four property tests with 1000 examples each (a copy with `max_examples=1000`, seed 2024) | 4 passed, 175 s | `runs/unit-property-soak-1000-examples.txt` |
| `.venv/bin/python -B evidence/2026-12-21-t17b-property-and-lab-tests/breakages.py <empty scratch dir>` | 12 deliberate breakages of the product on copies (the last one added in the follow-up), every one turns the named test red | `breakages/summary.txt`, one log per breakage |
| `.venv/bin/python -B evidence/2026-12-21-t17b-property-and-lab-tests/decoder-probe.py` | decoder property with 30000 examples holds; 20 MB of maximal headers: buffer peak 1500 of 1502 | `runs/decoder-probe.txt` |

The new tests add about 30 s to the suite (budget: 90 s): the four property tests 3.3 + 3.2 s
(server) and 5.7 + 5.5 s (client), the two lab files 12.6 s together with their set-up.
After the runs: `ip netns list` empty; `ip -br link`, `ip route` and
`/proc/sys/net/ipv4/ip_forward` identical to the values before the work (compared with `diff`).

## Flood against a slow client (five runs, `runs/lab-new-run*.txt`)

| Quantity | Values of five runs |
| :- | :- |
| RTT of the delayed line, min / median / max of 7 pings | min 80.3 to 81.0; median 81.0, 81.5, 81.5, 81.6, 82.0; max 82.0, 82.5, 83.5, 87.5, 89.0 ms (the control wants min 79 to 85, median at most 95) |
| login without flood (baseline) | 0.35, 0.35, 0.35, 0.35, 0.36 s |
| limit of the test = baseline + 2.4 s (ten times three round trips of 80 ms) | 2.75, 2.75, 2.75, 2.75, 2.76 s |
| the three logins during the flood | 0.34 to 0.35 s each, 15 of 15 succeeded |
| flood rate | 139.8 to 140.5 connections per second |
| connections opened / closed by the server / closed younger than 5 s / still open | 184 to 202 / 176 to 194 / all of the closed / 8 |
| age of the oldest connection that the server closed | 0.06 s |

Median of the five medians of the logins: 0.35 s; spread 0.34 to 0.35 s. The margin to the limit
is about 2.4 s. The three logins are the whole sample per run, so the test asserts "3 of 3", not a
statistic.

Outlier, not removed: in a development run (on a copy with the old eviction rule, log not kept)
one of five pings took 216 ms (mean 108 ms), so the control "RTT is about 80 ms" went red and the
breakage looked red for the wrong reason. The cause is scheduling noise of the VM (2 CPUs, the
flood and four namespaces running); two of the five final runs show a single ping of 87.5 and
89.0 ms. The control was changed from the mean of 5 to min and median of 7 pings: the minimum is
the line itself, the median says it is not a lucky one, and one slow ping can no longer fail it.

## Breakages (`breakages.py`)

The six unit-test breakages were run again with the final helpers of the follow-up (all ok);
the five lab breakages (flood and order) are from the first run, their tests did not change.

Each breakage is one edit in a fresh copy of `src tests scripts lab config deploy pyproject.toml`;
`lab/.lock` of the copy is a symlink to the project's lock. `busvpn.__file__` is the first line of
each log and is in the copy. The copies below are in the scratch directory of the run
(`/tmp/scratch/break-q7F1BC/copies/<name>`) and may be cleaned; the logs are in `breakages/`.
Paths of temporary directories in the stored logs were shortened to /tmp/scratch on 2026-12-22; nothing else in them was changed.

| Breakage | Tests that turned red | Why (first assertion) |
| :- | :- | :- |
| `server-passes-any-source`: the server's inbound rule allows any source | `test_server.py::test_frames_of_any_kind_after_the_login...` (12 of 12 seeds); the raw-bytes test only with 10 of 12 seeds (`breakages/server-passes-any-source-by-seed.txt`, measured before the follow-up; red in its rerun after it) | "a packet reached the device that the rule refuses: 4500...0a0a0a01" |
| `server-frames-after-close-are-handled`: `frames_to_tun` in `link.py` goes on after a CLOSE (the server and the client share it) | both server property tests | a packet written although the client had said goodbye first (a CLOSE and then the sentinel packet, `stream=b'\x04\x00\x01\x01'`) |
| `server-loop-does-not-survive-a-protocol-violation`: the `FramingError` of a connection is re-raised instead of answered with CLOSE PROTOCOL_ERROR | both server property tests | the exception leaves `run()`, the server stops and its shutdown sends `CLOSE 1` (SHUTDOWN) instead of `CLOSE 4` for `data_frame(b'')`; the tests also fail on `run() raised` |
| `client-passes-any-source`: the client's inbound rule allows any source | both client property tests | "a packet reached the device that the rule refuses" |
| `client-protocol-violation-is-not-final`: the client goes on with a new attempt | both client property tests | "the client went on after a final answer: with a new attempt, or it handled the frames behind the end" |
| `client-frames-after-close-are-handled`: the same edit in `link.py`, seen from the client | both client property tests | a packet written after the server's CLOSE |
| `eviction-closes-the-oldest-of-all`: the victim is the oldest of all pending connections (the old rule, minimal edit) | `test_flood.py` | "3 of 3 logins failed during the flood (exit code [3, 3, 3])": "connection lost: the peer ended the connection while reading, no CLOSE frame" |
| `eviction-is-the-old-method-verbatim`: `_evict_oldest` from `git show 1c27f64^:src/busvpn/server.py` | `test_flood.py` | the same, 3 of 3 failed |
| `order-up-swapped`: `server-net.sh up` turns forwarding on before it loads the rules | `test_gateway_order.py::test_an_up_whose_rules_cannot_be_loaded...` | "forwarding is 1 and the table is not loaded" |
| `order-down-swapped`: `down` deletes the table before it puts forwarding back | `..._put_forwarding_back_first[0]` and `test_a_down_that_stops_right_after_the_table_is_gone...` | "forwarding is 1, not the 0 that it was before up"; "forwarding is on and no rule of ours filters it" |
| `down-writes-0-and-not-the-saved-value` | `..._put_forwarding_back_first[1]` | "forwarding is 0, not the 1 that it was before up" |
| `welcome-after-login-ignored`: `link.py` line 335, `raise FramingError("WELCOME frame after login")` replaced by `pass` (follow-up) | `test_server.py::test_frames_of_any_kind...` and `test_client.py::test_frames_of_any_kind...`, with every seed 1 to 15 (`breakages/welcome-after-login-ignored-by-seed.txt`) | server: "the server did not end the session where the stream ends it: the last packet of the stream reached the device"; client: "the client went on after a final answer"; the minimal stream that hypothesis finds is `b'\x02\x00\x0c' + 12 bytes`, a second WELCOME |

The case `[1]` (forwarding was 1 before `up`) cannot see a swapped order, because both orders end
with 1; it is there for the value that `down` puts back, and `[0]` plus the "stops right after"
test are the ones that see the order.

Why the raw-bytes tests are not required to catch a missing source check: random bytes almost
never contain a sound IPv4 packet with a wrong source behind a valid frame header, so they are
aimed at the framing, the violation handling and the cut-off frame (they are red for the loop
and the finality breakages). The frames test is the one that checks the packet rules.

## Follow-up of the review: a second WELCOME was found only by chance

Finding of the review: with `raise FramingError("WELCOME frame after login")` in
`src/busvpn/link.py` replaced by `pass`, the client frames test passed with seeds 1 and 3 and failed
with seed 2 after 194 s, and the server frames test stayed green. The oracle names a WELCOME after
the login as a violation, the module docstring of `hostile_stream.py` promises it, but a WELCOME
with a payload of 12 bytes was only 2 of 7 branches of `_weird_frames()`, which runs in 4 of 10
streams, and a CLOSE in front of it hides it (frames behind a CLOSE are not handled). The guard
counted a violation of any kind, so a run without one still passed. We reproduced it before changing
anything: on a copy with that edit and the tests as reviewed, the server test was green with seeds 1
to 5 and the client test red only with seed 2 (table below).

What changed (tests only, `tests/unit/hostile_stream.py`, `test_server.py`, `test_client.py`):

- `reference()` says which violation it is: `Outcome.violation` is `"framing"` (the decoder refuses
  the stream and discards the frames of that read) or `"welcome"` (a WELCOME of the right length;
  the frames in front of it were handled). `Seen` records `violation-framing` and
  `violation-welcome`; the old prefix `violation` still counts both.
- `frame_streams()` has a scenario `welcome`: a second WELCOME of the right length (the valid
  payload, 12 zero bytes or 12 random bytes) at a random place among the good frames and no CLOSE,
  3 parts in 13, about one stream in four (the other scenarios are 3, 3, 3 and 1 parts). It is
  therefore reached before any CLOSE in every run.
- The vacuity guards of both frames tests (server and client) require `violation-framing` and
  `violation-welcome` next to the other kinds. For a WELCOME the written packets must equal the
  reference exactly (the frames in front of it are handled), for a framing violation nothing may be
  written. Check that the guard can fail: on a copy with the scenario removed, both frames tests with
  seeds 0, 1 and 2 (6 runs) failed on the guard in 4 runs, with `Seen(... 'violation-framing': 26
  ...)` and no `violation-welcome`; in the other 2 runs a second WELCOME still came up by chance
  from the old branch, which is exactly the chance that the scenario removes.
- Why 194 s: when a program does not stop where it must, every failing example waited for a
  timeout (5 s, `TIMEOUT`) and hypothesis shrinks with about 40 such examples. The stream always
  ends with a packet that the program passes if it reads it as a frame (`SENTINEL`). Now the
  server test (`read_the_end`) and the client driver (`stop_when`) stop at once when that packet
  reaches the device: a failing example takes milliseconds. That was cheap; `max_examples` is
  unchanged (100).

Per seed, frames tests on the copy with the WELCOME check replaced by `pass`
(`breakages/welcome-after-login-ignored-by-seed.txt`; one pytest run per seed, fresh hypothesis
database, two runs in parallel on 2 CPUs):

| seed | server before | client before | server after | client after |
| :- | :- | :- | :- | :- |
| 1 | green 5.4 s | green 8.4 s | red 6.2 s | red 11.5 s |
| 2 | green 5.8 s | red 194.6 s | red 4.2 s | red 5.4 s |
| 3 | green 5.7 s | green 8.1 s | red 3.8 s | red 4.8 s |
| 4 | green 5.3 s | green 8.1 s | red 3.3 s | red 4.0 s |
| 5 | green 5.6 s | green 8.1 s | red 8.9 s | red 11.8 s |
| 6 to 15 | not run | not run | red 3.3 to 5.4 s (10 of 10) | red 4.0 to 8.7 s (10 of 10) |

Before: 0 of 5 red on the server, 1 of 5 on the client. After: 15 of 15 on each. The slowest red
run is 11.8 s (shrinking). On the real tree nothing changed in the speed of the tests: the frames
tests take 3.2 s (server) and 5.8 s (client), the whole unit suite 975 passed in 92.3 s as before.

Runs on the real tree after the follow-up (`runs/welcome-fix/`): the four property tests with
seeds 0, 7 and 42: 4 passed each (19.6, 19.8, 18.6 s); `test_server.py` five times in a row: 69
passed each (31.04, 31.26, 31.11, 30.76, 31.21 s); `test_client.py` five times in a row: 157 passed
each (55.99, 55.34, 54.94, 55.81, 55.37 s); the whole unit suite 975 passed in 92.3 s
(`runs/welcome-fix/full-unit.txt`); ruff check, ruff format --check and mypy src clean.

An unrelated flake that is not hidden: in a first series of five runs of `test_server.py`, run 3
failed once at `test_the_server_sleeps_until_the_nearest_of_the_keepalive_and_a_handshake_deadline`
(`tests/unit/test_server.py:1265`, `assert time.monotonic() - logged_in <= 0.3 + 0.25`, measured
0.876 s). It is an existing test with a 0.25 s margin and it does not use the new helpers. Another
experiment of the review (`exp2.sh`, not kept in this repository) was running on the same 2-CPU VM
at that moment. The output is kept in `runs/welcome-fix/first-series-with-one-flake/`; the series was then run again from the
start and passed 5 of 5 (the files in `runs/welcome-fix/`). The margin is worth a look by the
authors of that test if the suite runs on a busy machine.

## Item 5: the frame decoder

No gap found. `tests/unit/test_framing.py` already has a property against an independent reference
for any split of structured and arbitrary streams, with the bound on the buffer checked after every
piece, and `tests/unit/test_packets.py` has an independent explanation of acceptance. To
back that up the property was run with 30000 examples instead of the usual number
(`decoder-probe.py`, 94 s, passed), and 20 MB of frames that are all maximal headers kept the
buffer at 1500 bytes (limit 1502) and traced memory at 0.04 MiB.

## Not covered

- The failure of the write to `/proc/sys/net/ipv4/ip_forward` itself: an `nft` function cannot
  inject it, and the sysctl of the namespace is the only thing that could be broken; `up` is
  checked only for a failing rules load, `down` for a failing deletion and for a stop after it.
- Many attackers or NAT (one address for many) in the flood: accepted as F6.
- A stream split into several TLS records or several reads: each hostile stream is one TLS
  record (at most 16 KiB), so splitting is covered only by the decoder properties of
  `test_framing.py`, not end to end.
- The lab proves the logic in namespaces with a netem delay, not a real network or two machines.
