# T12: access and refusal tests, and the proof that they can fail

Result of 2026-12-20. Namespace lab on the server VM, not two machines.

- Commit: `f2997d0` plus the uncommitted files `tests/integration/*` (new: `peer.py`,
  `test_access.py`, `test_crl.py`, `test_detours.py`, `test_hostile_peer.py`, `test_identity.py`,
  `test_route_conflicts.py`, `test_sessions.py`; changed: `conftest.py`, `harness.py`, `tools.py`,
  `wire.py`) and this directory.
- Environment: Debian 13 (trixie), kernel 6.12.122, 2 CPUs, Python 3.13.5, OpenSSL 3.5.10,
  tshark 4.4.19, tcpdump 4.99.5. Programs run as root inside `vl-client`, `vl-wan`, `vl-server`,
  `vl-lan`; pytest runs as a normal user.

## Commands and results

| Command | Result | Raw output |
| :- | :- | :- |
| `.venv/bin/pytest -q -m netns` (three times in a row) | 42 passed each time, 184, 185 and 181 s | `runs/netns-run1.txt`, `-run2.txt`, `-run3.txt`, `runs/netns-times.txt` |
| `.venv/bin/pytest -q` | 808 passed in 209 s | `runs/full.txt` |
| `.venv/bin/python evidence/2026-12-20-access-tests/breakages.py <empty scratch dir>` | 16 deliberate breakages of the product on copies, all turn the new tests red | `breakages/summary.txt`, one log per breakage |

`runs/full-background-launch-sigint-ignored.txt` is an earlier full run that failed three tests of
`tests/unit/test_client.py` (all `[2]`, SIGINT). It was started as a background job, so SIGINT was
ignored in the processes that those unit tests start. The same tests pass in the foreground (75 of
75). Start the full suite from a terminal or in the foreground.

## Breakages (`breakages.py`)

Each breakage is one edit in a fresh copy of the project (without `.venv`, `.git`, `pki`), run with
`PYTHONPATH` pointing into the copy; `busvpn.__file__` is checked to be in the copy, and the harness
passes `PYTHONPATH` on to the programs that sudo starts (`ROOT_ENV`).
Paths of temporary directories in the stored logs were shortened to /tmp/scratch on 2026-12-22; nothing else in them was changed.

| Breakage | Tests that turned red |
| :- | :- |
| server without the CRL check (`VERIFY_CRL_CHECK_CHAIN` off) | revoked certificate accepted; expired CRL and CRL without the intermediate no longer lock out; revocation test |
| CRL read once at start | bad CRL stays bad after the good one is written; vanished CRL file goes unnoticed; revocation test |
| server does not check the purpose (`X509_PURPOSE_ANY`) | `bad/wrong-eku` accepted |
| client does not check the server name | server with a certificate for another name accepted |
| client certificate optional on the server | client without a certificate gets past TLS |
| TLS 1.2 allowed | TLS 1.2 client gets past TLS |
| server packet rule without the source check | spoofed sources reach vl-lan (with and without firewall) |
| server packet rule without the destination check | a hostile packet leaves towards the WAN (without firewall); counters differ (with firewall, which stops the packet itself) |
| server packet rule allows IP options | counters differ. The packets do not reach vl-lan: the kernel does not forward source routes |
| client packet rule without the source check | the foreign source of `ping -I` is not counted by the client (the server's rule still stops it) |
| firewall without the final drop of the forward chain | WAN to LAN host, WAN to client address, LAN to client connection |
| firewall without the rule for the tunnel address | WAN to 10.10.10.1 answered |
| firewall: replies rule without `ct state` | a connection from the LAN to the client passes |
| client without the conflict check | the three conflicts between routes; the policy rule is found by another check and stays green, as it should |
| routes set with a wider network than configured (/24 as /16) | page test (neighbouring networks in the tunnel), wider-route test |
| `busy` check removed | second name is not told busy |
