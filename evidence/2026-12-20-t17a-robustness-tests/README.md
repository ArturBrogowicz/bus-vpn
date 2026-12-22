# T17a: robustness tests with the real programs, and the proof that they can fail

Result of 2026-12-20. Namespace lab on the server VM, not two machines.

- Commit: `2e8cbd3` plus the uncommitted files `tests/integration/test_reconnect.py`,
  `tests/integration/test_route_watch.py` (new), `tests/integration/harness.py`, `tools.py`,
  `wire.py` (additions only) and this directory.
- Environment: Debian 13 (trixie), kernel 6.12.122, Python 3.13.5, iproute2 6.15.0, tshark 4.4.19,
  tcpdump 4.99.5. Programs run as root inside `vl-client`, `vl-wan`, `vl-server`, `vl-lan`; pytest
  runs as a normal user. The cut is `tc qdisc add dev <dev> root netem loss 100%` in `vl-wan`
  (`c0`, `s0`) and, for the cut of one client only, in `vl-client` (`eth0`).
- No TLS key log was written. The captures live in the temporary directory of each test run and
  are not kept here.

## Commands and results

| Command | Result | Raw output |
| :- | :- | :- |
| `.venv/bin/pytest -q tests/integration/test_reconnect.py` (five times in a row) | 5 passed each time: 84.9, 84.9, 84.7, 84.8, 84.8 s | `runs/reconnect-run1.txt` to `-run5.txt` (with the measured times, `-rP`) |
| `.venv/bin/pytest -q tests/integration/test_route_watch.py` (five times in a row) | 11 passed each time: 31.1, 31.0, 31.4, 31.4, 31.4 s | `runs/route-watch-run1.txt` to `-run5.txt` |
| complete suite in four chunks (a command of more than 180 s is moved to the background by the tool, and a background job ignores SIGINT, see the T12 evidence) | 971 unit + 25 + 17 integration + 16 new = 1029 passed; 75 + 89 + 88 + 114 = 366 s | `runs/full-unit.txt`, `full-integration-a.txt`, `full-integration-b.txt`, `full-integration-t17a.txt` |
| `.venv/bin/python evidence/2026-12-20-t17a-robustness-tests/breakages.py <empty scratch dir>` | 9 deliberate breakages of the product on copies, every one turns tests red | `breakages/summary.txt`, one log per breakage |

The two new files add 114 s to the suite (budget: 180 s). The five runs of both files are of the
final version of the files. An earlier set of five runs of `test_reconnect.py` (before the print
statements for the times below were added) passed as well; its output was not kept.
The end of the client after an injected route is checked against 3 s (`AT_ONCE`): in an
exploratory run the command and the exit together took 0.05 to 0.1 s (not kept).

## What was measured in the lab (five runs, `runs/reconnect-run*.txt`)

| Quantity | Values |
| :- | :- |
| cut of the WAN until the server ends the session | 15.0 s (four runs), 15.1 s |
| cut of the WAN until the client ends the session | 15.0 s (five runs) |
| repair until the client is connected again (repaired right after "attempt 1 failed", so it waits for the pause of 2 s) | 1.9 s (five runs) |
| server killed with SIGKILL, started again: client connected again after the server listens | 0.9 s, 1.0 s (four runs) |
| repair until the client ends with the revoked certificate (exit code 4) | 1.0 s (five runs) |
| repair until the client is told "busy" (exit code 4) | 0.5 s (five runs) |

All values are from the namespace lab. Both sides end at 15.0 s and not at 10 to 15 s because the
test pings right before the cut, so the last frame arrived just before it.

## Breakages (`breakages.py`)

Each breakage is one edit in a fresh copy of `src tests scripts lab config deploy pyproject.toml`;
`lab/.lock` of the copy is a symlink to the project's lock. `busvpn.__file__` is checked to be in
the copy, and the harness passes `PYTHONPATH` on to the programs that sudo starts (`ROOT_ENV`).
Paths of temporary directories in the stored logs were shortened to /tmp/scratch on 2026-12-22; nothing else in them was changed.

| Breakage | Tests that turned red |
| :- | :- |
| `Backoff` never retries (first and longest pause 1e5 s) | WAN cut and repair; killed server restarted; revoked during the cut; place taken during the cut (4 of 5, the exit-code-3 test is not about reconnecting) |
| BUSY is not final | place taken during the cut; `test_sessions.py::test_another_name_is_told_busy_and_the_first_session_goes_on` |
| refusal of the certificate is not final | revoked during the cut |
| every end of a connection is exit code 4 | first attempt without a server (must be 3) |
| no dead peer detection (`DEAD_AFTER` 1e5 s) | WAN cut and repair; revoked during the cut; place taken during the cut |
| `RouteWatch.poll` does nothing | all 11 of `test_route_watch.py` |
| `_wait` does not register the route watch | the three states of a reconnect (pause, connect, handshake); the connected tests stay green, as they should |
| every route change ends the client | all 11 (the sentences do not fit, and "an unrelated network" ends the client) |
| client drops its LAN route while the connection is down, puts it back after, route watch off | WAN cut and repair, at the comparison of tun0 and the routes with the connected state |
| the same, with that comparison and two others switched off in the copy of the test | WAN cut and repair, at `a private address in the clear, client side`: three plaintext pings on the WAN |
