# Decisions

Result of the kickoff meeting on 2026-12-19, extended during the work. Binding for the implementation. Where this file and phase 1 disagree, this file wins and the final specification explains the change.

"Authors" means a choice made by the authors. "(design)" marks a technical choice made while planning and confirmed by the authors, "(implementation)" one that came up while coding. Requirement and gap numbers refer to `docs/REQUIREMENTS.md`.

## Scope

| ID | Decision | Reason | By | Settles |
| :- | :- | :- | :- | :- |
| D01 | The server is our own minimal Python program. It shares the framing and TLS code with the client | Full control over mTLS and the demo; every line can be explained; no extra moving part | Authors | G1, R3 |
| D02 | The client reaches a private LAN behind the server. Tunnel subnet `10.10.10.0/24` (server `.1`, client `.2`), LAN `10.10.20.0/24`. Split tunnel: the default route never changes | Keeps the routing table of slide 16 and adds the network that makes a remote-access VPN useful | Authors | G2, R5, R7, R8 |
| D03 | One active client at a time. State is kept per session object, so that more clients can follow without a rewrite | Shortest way to a working tunnel | Authors | R6 |
| D04 | Scope is the core plus robustness: clean shutdown, reconnect, dead peer detection, limits, negative certificate tests, revocation, measurements | Covers the required analysis of correctness and performance without extras that threaten the date | Authors | G8, R11 |
| D05 | A second connection while a session is active: the same identity replaces the old session, any other identity is refused with a clear "busy" reason | After a network cut the client must get back in without waiting for the server to notice the dead session | Authors (design) | D03, G8 |
| D29 | IPv4 only, inside the tunnel and for the connection between client and server. Anything else read from `tun0` or received in a DATA frame is dropped and counted under one reason, "not IPv4" | The authors confirmed on 2026-12-19 that IPv6 is not needed. The kernel sends IPv6 packets into `tun0` on its own, so they have to be dropped on purpose | Authors | R6 |

## Environment

| ID | Decision | Reason | By | Settles |
| :- | :- | :- | :- | :- |
| D06 | The final demo runs between two VirtualBox VMs: this one is the server, the second one is the client. The second VM exists; its network still has to be configured | Wireshark shows real traffic between two machines | Authors | R10 |
| D07 | The VMs are connected through a second network card in a host-only network with static addresses. The bridged card `enp0s3`, which carries SSH, stays untouched | Independent of the network at the university | Authors | R10 |
| D08 | In the demo the private LAN is a network namespace with a small web service on the server VM, not a third VM | Same routing and forwarding as a real LAN, less RAM and one machine less that can fail | Authors (design) | G2 |
| D09 | Debian packages may be installed and root may be used inside the namespace lab without a separate approval. Every change to sysctl, nftables, systemd or network cards of the real system is approved separately by the owner of the VM | Work does not stall, SSH stays safe | Authors | - |
| D10 | A current VM snapshot exists (confirmed on 2026-12-19) | Only complete undo; condition for M1 | Authors | - |

## Security

| ID | Decision | Reason | By | Settles |
| :- | :- | :- | :- | :- |
| D11 | PKI: Root CA, Intermediate CA, leaf certificates. Both sides trust only the root; the peer sends leaf plus intermediate | As on slides 8 to 11 | Authors | R9 |
| D12 | Access needs a valid client certificate that is not on the CRL. There is **no list of allowed clients** (an allow-list was considered) | Less configuration | Authors | R4, G8 |
| D13 | Consequences of D12: issuing a certificate is the access decision. The CA keys stay on this VM in the author's account; the VPN service runs under its own account and cannot read them; the Root CA key is additionally encrypted with a passphrase. The server accepts only certificates with the `clientAuth` purpose. The CRL is the only way to lock a client out, so a missing or expired CRL refuses everyone | Without a list these checks carry the whole access control. Live revocation in the demo needs the intermediate key and there is no third machine. The documentation states that a real deployment keeps the CA on a separate machine | Authors (design), changed on 2026-12-19 | R4, G8 |
| D14 | The server reads the CRL again for every new connection. Revocation therefore works at the next connection without a restart. A session that is already open is not cut; this is documented as a limitation | Simple to explain and to show live | Authors (design) | G8 |
| D15 | TLS 1.3 only | As promised in phase 1; both ends are ours, so there is nothing to be compatible with | Authors | R9 |
| D16 | Key exchange stays at the OpenSSL default. Verified on this VM on 2026-12-19: OpenSSL 3.5.10 negotiates the hybrid group X25519MLKEM768 with TLS_AES_256_GCM_SHA384. Documents describe this, not plain ECDHE as on slide 9 | Correct and a good point for the presentation (post-quantum key agreement) | Authors (design) | G6 |
| D17 | Client key file: mode 0600 is enforced at start, an encrypted key with a passphrase is supported but optional | Reconnect and demo run without a prompt | Authors | R4 |
| D18 | TLS session keys can be written to a file only behind an explicit debug option that prints a warning. Used for the Wireshark part of the demo with lab traffic, deleted afterwards | In TLS 1.3 certificates are encrypted, so mTLS is otherwise invisible in a capture | Authors (design) | G5, R10 |
| D28 | The client connects to a configured address, and the certificate is checked against a separately configured server name, `vpn.bus.lab` (DNS entry in the certificate, no IP entry) | One server certificate works in the lab and in the demo, although the addresses differ | Authors (design) | R9 |
| D30 | Packets with IP options are dropped in both directions | A source route option makes the real destination something other than the destination field that we check. Costs nothing but `ping -R` | Authors (implementation) | R6 |
| D31 | The client accepts a tunnel subnet from the server only with a prefix of /16 to /30 | The kernel routes the whole subnet into the tunnel. A prefix of /1 would hijack half of the client's traffic and break the split tunnel | Authors (implementation) | R7 |
| D32 | When the client gives up (from T14 on). The first connection attempt: every failure ends the program with its reason, because the user is sitting in front of it. After it has been connected once, it retries everything except an answer that provably comes from the real server, that is, after a completed handshake: it refuses our certificate, says "busy" (only at the first attempt since D35) or "replaced", breaks the protocol, or announces other tunnel settings than before. Exit code 4 means exactly this, "the real server said no"; every other end of a connection is 3. An alert during the handshake, a wrong server certificate and a damaged record are therefore retried | Until the handshake is complete, anybody on the network can forge a TLS alert or pose as a server. That must not switch the VPN off for good (T13, F5). Every retry checks the server again, so nothing is weakened | Authors (design), 2026-12-20 | G8 |
| D33 | While it runs, the client checks its routes whenever the kernel reports a change of links, routes or policy rules (netlink socket), not on a timer. If private traffic would leave another way than through `tun0`, the client ends with the reason | Protection against injected routes (TunnelVision, CVE-2024-3661). Checked in the lab on 2026-12-20: the kernel reports an added route or rule within milliseconds. A check every 5 s would leave 5 s of plaintext and start processes for nothing. Limits (corrected after T18 F11, commit 1f27007): any policy rule that is added, removed or changed after the start ends the client, whatever it selects, and a route to a part of our networks in any routing table is a conflict. The rules that exist when the client starts are trusted together with where they lead: if one of them sends traffic to a table with a wide route (a default route) through another device, private traffic leaves unencrypted and the client does not notice; the start names such rules in a WARNING (shown in the lab: 3 of 3 pings in plaintext, the rest stays in the tunnel). Any process with CAP_NET_ADMIN can add rules, not only an attacker. IPv6 is not watched (D29); no limit on the number of checks, because that would be a window for an injected route; after the client has ended nothing protects the traffic (F1) | Authors (design), 2026-12-20 | R7 |
| D34 | Both programs switch IPv6 off on their own TUN device (`/proc/sys/net/ipv6/conf/<device>/disable_ipv6`) before the device comes up. The setting belongs to the device and disappears with it. If the kernel has no IPv6, nothing is done | Without it the kernel sends its own IPv6 packets (neighbour discovery) into `tun0` at every start. They are dropped by D29 anyway, but a WARNING "not IPv4" at every start looks like a fault in the demo and has to be explained. No packet that cannot be carried is the simpler story. On the real server this runs only with the deployment approved for T21 | Authors (design) | D29, R5 |
| D35 | Amends D32 (finding F10). BUSY ends the client (exit 4) only at the first attempt. After a session has existed, BUSY is retried with the usual pauses (1, 2, 4, 8, 16, 30, 30 s), and the client keeps tun0 and its routes meanwhile. A refused certificate, REPLACED, a protocol violation and other tunnel settings stay final. Every final end after a session has existed says in the log that the tunnel is gone and that traffic for the private networks now leaves unencrypted (F1) | BUSY is a passing state: another client took the place while this one was cut off. Ending for good would remove tun0 and send LAN traffic in plaintext without anybody attacking. REPLACED stays final, so two clients with one certificate cannot push each other out in a loop | Authors (design), 2026-12-21 | G8, F10 |
| D36 | A time-boxed experiment in the namespace lab, at most about half a day of work: does a shorter queue of the TUN device (`txqueuelen`) and/or a limit on unsent data in the outer socket (`TCP_NOTSENT_LOWAT`) shorten the round trip inside the tunnel under loss? It is measured with the T20 method (40 s loss series and the throughput series, the same checks). The change is adopted only if the inner round trip under loss falls clearly (ranges apart) and the throughput without loss does not fall (ranges overlap or higher). Otherwise it stays a documented experiment and the code is unchanged. Either way the result goes into the specification **Result (2026-12-21, `evidence/2026-12-21-d36-queues/`, every series recomputed from the raw JSON): not adopted, the code is unchanged.** At 1 % loss a tun queue of 64 cuts the inner round trip from 1053 to 479 ms, and 263 ms together with a 32 KiB lowat. But without loss at 10 ms each way the throughput falls from 316 to 19 Mbit/s. Lowat alone gives -17 %, with overlapping ranges. A longer queue (5000) raises throughput at 20 ms to 492 Mbit/s but makes the round trip 2.4 s under loss. A fixed packet count cannot fit both cases; a time-based queue limit (AQM) was not tried | T20b: the inner round trip is 0.7 to 1.4 s under loss, and the outer send queue explains only 0.2 to 0.8 s of it. The lecturer is likely to ask about TCP over TCP | Authors (design), 2026-12-21 | R11, F18 |
| D37 | The client VM uses its own certificate `bus-client` (issued 2026-12-21, valid until 2027-06-19). `client1` and `client2` stay for checks on the server VM. The bundle travels by `scp` from the client VM to `beton@192.168.56.10` with a password, and is deleted on both sides after the install. Wireshark with its GUI is shown on the client VM (`install-client.sh --wireshark`) | A second session with the same name replaces the first (D05), so an `s_client` check with `client1` on the server would end the demo client. The client VM is the user's side of the tunnel: `enp0s8` shows only TLS and `tun0` the plain packets | Authors, 2026-12-21 | T22, T24 |

## Delivery

| ID | Decision | Reason | By | Settles |
| :- | :- | :- | :- | :- |
| D19 | Command line with a TOML configuration file and readable status output. Certificate and key can also be given as start parameters | Least code outside the topic; slide 17 promises the certificate at start | Authors | R4 |
| D20 | Presentation II is on 2027-01-12. Feature freeze on 2027-01-08 at the latest. Final report due by 2027-01-26 | Course calendar | Authors | - |
| D21 | No work from the authors on 24 to 26 December and 1 January; otherwise they are available at any time | Availability | Authors | - |
| D22 | Documentation in Polish, LaTeX, continuing `docs/spec/main-bus.tex`. Compiled on this VM. The figure `rsc/BUS-Proj-diagram.png` is missing and will be redrawn, because the server is no longer an empty box | Continuity with the phase 1 draft | Authors | G4, G7 |
| D23 | The final documents correct phase 1 where it was wrong: packets from TUN are plaintext and TLS encrypts them (G4); stunnel wraps TCP streams, not any protocol (G7) | The specification has to be right | Authors (design) | G4, G7 |
| D24 | Performance is measured with and without the tunnel: throughput in both directions, latency, setup time, CPU, and throughput under packet loss. Namespace and two-machine results are labelled separately | Required by the brief, absent from the phase 1 test plan | Authors (design) | G3, R11 |
| D25 | Local repository plus a private remote. Settled on 2026-12-21: a **private** GitHub repository `bus-vpn`, created with the `gh` CLI; Paweł is added as a collaborator. Pushed after each milestone | Backup outside this VM and access for Paweł | Authors | - |
| D26 | Commit messages describe the technical change only, without co-author lines | Readable history | Authors | - |
| D27 | Artur presents TLS, certificates and mTLS; Paweł presents TUN, routing, frame format and measurements. The demo is done together | Each author explains a closed part | Authors | - |

## Out of scope

- several clients at the same time, address pool, traffic between clients
- routing all traffic through the tunnel, DNS through the tunnel
- IPv6, inside the tunnel and outside (D29)
- TLS 1.2, DTLS or any UDP transport
- stunnel as a product component; it appears only in the text as a comparison
- list of allowed clients, OCSP, automatic certificate renewal, cutting a running session on revocation
- graphical interface or live terminal dashboard
- systems other than Linux

## Accepted findings

Security review findings that are accepted instead of fixed, with a reason. Findings that will be fixed are in the plan at the task that fixes them.

### T13, end of M3 (2026-12-20)

| Finding | Decision | Reason |
| :- | :- | :- |
| F1: after the client has ended (Ctrl+C, refusal, crash, `kill -9`) packets for the private LAN follow the default route, unencrypted | Accepted on 2026-12-20 as a documented limit; no kill switch | Confirmed in the lab: three pings in plaintext on the WAN after `kill -9`. Without the VPN the machine behaves as before its start and nothing of ours is left behind. During a lost connection the client keeps `tun0` (T14), so nothing leaks then. T25 documents it |
| F2: without the firewall of `deploy/server-net.sh` a client reaches every service of the server, not only ping | Not checked by the VPN program. T21 makes the service refuse to start without the table | The program knows the LAN as a network, not which address in it is the server's own (`10.10.20.1`), so a rule in the program would close only half of it. The kernel is the right place |
| F3: a revoked client keeps its open session, and no other client gets in meanwhile | Accepted, with a remedy: restart the server after the revocation. The session ends, the revoked client cannot come back, everybody else reconnects (T14) | D14 stays simple. T21 puts this into the command that publishes a CRL; T25 documents it |
| F6, remaining part: many attackers with different addresses can still push out a real client's handshake; a flood costs throughput (one thread for everything) | Accepted after the improvement in T15 | Needs protection in front of the server, like for every public service. Memory, open files and running sessions stay safe. Measured in T15 (lab, 80 ms RTT): one address at 140/s, 10 of 10 logins (run 1) and 20 of 20 (run 2), against 0 of 20 with the old rule; 20 addresses at 140/s in total, 0 of 10 (run 2 only). At about 700 refused connections/s the single thread is at 95 to 100 % CPU and `iperf3` loses 43 %, fully back afterwards (run 2 only) |
| Late packets of a previous client's connections can reach the next client, because both get `10.10.10.2` | Accepted | Both clients have the same rights in the LAN. One client at a time is D03 |
| `--keylog`: the file is opened by name a second time by OpenSSL | Accepted | Debug option for the lab only (D18), off by default, prints a warning |
| Incomplete IP fragments from a client with a valid certificate use memory of the server's kernel | Accepted, not tested | The kernel limits this memory by itself |
| The lab account has `sudo` without a password on the machine that also holds the CA | Accepted for the project | Needed for the lab (D09). The VPN service gets its own account without these rights (T21) |

### T15, limits of the server (2026-12-20)

Found and measured in the lab during T15, not repeated independently. Both need a valid, not revoked client certificate.

| Finding | Decision | Reason |
| :- | :- | :- |
| F8: a client with a valid certificate that logs in and out in a loop writes two session lines per login: 360 logins/s, about 130 KB/s of log, 67 % CPU | Accepted. Remedy: revoke the certificate; the next login is refused and falls under the limit for strangers | Session lines are never left out on purpose (T15), because each of them matters. A per-name cooldown would change D05. Abuse by a known holder of a certificate is answered by revocation, not by a limiter |
| F9: a client with a valid certificate that floods KEEPALIVE frames (554k/s) makes one loop step take about 0.1 s; a stranger's handshake then takes about 330 ms instead of 3 ms | Accepted | The loop never stops, memory stays bounded, and the only session affected is the flooder's own (D03, one client). A cap on frames per read would change the tuned loop of both programs shortly before the freeze |


### T18, end of M4 (2026-12-21)

Independent review of `git diff ff7bea1 HEAD -- src` (M4). No way in without a valid certificate, no crash or unbounded growth found. Findings F10 to F16 below are as the reviewer reported them; "verified by experiment" means the reviewer's own lab run, not repeated unless noted.

| Finding | Decision | Reason |
| :- | :- | :- |
| F10 (medium, verified by experiment): after a lost connection, another client can take the free place; the returning client gets BUSY, which D32 treats as final (exit 4). Its tun0 and routes are gone, so LAN traffic follows the default route unencrypted (F1) | Fixed in T18d (commit 70bfbba): D35, decided on 2026-12-21 (BUSY final only at the first attempt; every end after a session says that the tunnel is gone) | BUSY is a passing state, unlike a refused certificate. The F1 acceptance assumed "during a lost connection the client keeps tun0" |
| F11 (low, verified by experiment): a policy rule with a selector that `ip route get` does not reproduce (protocol, port, uid, mark, a range without the first host) sends LAN traffic around tun0 without ending the client | Fixed in T18c (commit 1f27007): any change of the IPv4 policy rules after the start ends the client; the conflict check reads all routing tables; rules that exist at start are named in a warning. The D33 limit text is corrected accordingly | The approved D33 text promised a narrower limit. The fix keeps that promise instead of widening the text |
| F12 (low, verified by experiment): an `OSError` while loading the CA or the CRL (file replaced with `rm` then `cp` during a flood) ended the whole server | Fixed in T18a (commit c408b9d): every file error becomes `TlsSetupError`, which refuses that one connection. T21 publishes the CRL with an atomic rename | "Nothing a connection does may end the server" (server.py); D14 reads the CRL for every connection |
| F13 (low, verified by experiment): trust files (CA, CRL, own chain) writable by group or others are accepted | Fixed in T18a (commit c408b9d): refused, with the file and its mode in the message. Ownership and the parent directory are part of the deployment (T21: root-owned directory) | A user who can write the CA or the CRL decides who gets in |
| F14 (medium, mechanism verified, a full table not reached): `server-net.sh up` makes conntrack follow all IPv4 traffic of the machine; a flood of completed connections can fill the table (65536) and new connections, SSH included, are then dropped for about 2 minutes | Fixed in T18b (commit 3d25745): only tunnel traffic is tracked. Price: another firewall that relies on `ct state` would not recognise the untracked packets, so `up` refuses with 78 while such a table exists. Remaining limit: a stateful firewall loaded after `up` cuts untracked traffic, SSH included (`status` warns); iptables-legacy is not seen | The firewall needs conntrack only for the tunnel and the LAN |
| F15 (info, from reading): a session outlives the validity of its certificate | Accepted | Like revocation (D14, F3): validity is checked at every handshake, so a session ends with the next reconnect; the remedy is the same restart. Lab certificates are valid far beyond the project |
| F16 (info, observed): the pause before a new attempt starts at 1 s again after every successful login, so a server that drops the client right after WELCOME causes a cycle of about 2 s and about 4 log lines per cycle | Accepted | Files and memory stay constant (53 cycles). Only a server with a valid certificate or a man in the middle that resets connections can cause it, and the log shows it |


### M5 review of the evidence (2026-12-21)

Independent review of `evidence/2026-12-21-t19-captures/` and `evidence/2026-12-21-t20-performance/`. No key material in git, the scripts cannot change the real system, and the T19 verdicts mean what they say. Main table numbers of T20 recomputed twice, independently: identical. F18 confirmed from the stored JSON.

| Finding | Decision | Reason |
| :- | :- | :- |
| F18 (high): "no TCP-over-TCP collapse, the inner connection never saw a loss" holds only for the average throughput of 10 s runs; the inner round trip is 0.3 to 1.5 s under loss, and 40 s runs show inner retransmissions and stalls | Fixed in T20b (scripts d617f09, evidence 22e2dfd): 40 s loss series in `runs/full40`, columns for the inner round trip and the seconds without data, `phases.py` (10 s against 40 s), a sampler of the outer send queue and the tun0 drops (`runs/drops40`), and a corrected README section. The 40 s figures were recomputed from the raw JSON: identical | A slide must not claim what the data contradicts |
| F19 (medium): a run that times out waiting for the lab lock removes the lab of the run that holds it (scripts and the integration conftest) | Fixed in T20b (d617f09): the scripts and `tests/integration/conftest.py` clean up only after they hold the lock. `selftest.py` shows it, with a control that runs the old code and destroys the other lab | Destroys another run and then reports a clean state |
| F20 (medium): "throughput limited by the CPU" is not shown; no program is saturated | Fixed in T20b (22e2dfd): the README says that no program is saturated and that what limits the throughput was not measured; "Mbit/s per core" is labelled as an extrapolation | Same |
| F21 (low): a second signal during cleanup leaves the throwaway key log and PKI in /tmp | Fixed in T20b (d617f09): signals are ignored from the first one until the temporary directory is gone. `selftest.py` shows it with two SIGTERM, plus a control on the old code that leaves the directory | Lab-only keys, but the rule is that key logs are deleted |
| F22 (low): R3 accepts a factor of 3 (one-sided loss passes); R4 under load fails only without any reply | Fixed in T20b (d617f09, 30239f3): R3 judges each qdisc on its own (50 % or 4 standard deviations, whichever is wider; breakage `loss-one-side` fails); R4 needs the idle ping answered in full and treats a lost loaded ping as a result. The rule for a lost loaded ping is tested only on made-up numbers, because none was lost | The data is right; the checks are looser than the README says |
| F23 to F25 (low): breakage claim covers 5 of 12 checks; session-to-session variation not mentioned; several sentences can mislead on a slide (0.77 ms includes forwarding, ratios above 1, V1.5 PASS, S1 count, V2.2 IPv4 only) | Fixed in T20b (22e2dfd): seven breakages cover R1 to R6, and the README names L1, C0, S1 and C1 to C3 as without a breakage. There is a session table and a slide figure as a range. The other wording is fixed. V2.2 counts IPv6 frames that are not ICMPv6, and breakage `ipv6-leak` fails it | Slides are read without the README |
| F26, F27 (info): the second check run is not mentioned; the capture recipe still says type 11 both ways | Fixed in T20b (d617f09, 22e2dfd): the T19 README describes the check run (`runs/check-run`), and the recipe says 13 and 11 from the server, 25 from the client | Consistency |
| F28 (info): throwaway key logs and PKI copies in a temporary working directory | Deleted on 2026-12-21 (the ones named); the temporary directory is wiped before hand-in | Hygiene |
