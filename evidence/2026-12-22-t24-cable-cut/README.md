# T24: the cable cut between the two VMs, 2026-12-22

Result of 2026-12-22. **Two VirtualBox VMs on one laptop (host-only network 192.168.56.0/24), one run
by hand. Not the namespace lab, and not a series of runs: there is no median and no spread, every
number below is a single observation.** Stage E of the demo script and Presentation II cite this file.

Every statement carries one of four labels:

- **[measured]**: it is a line, or a difference of two lines, in `raw/`. The line is named.
- **[computed]**: arithmetic on measured lines and on constants of the code (file:line given).
  `timeline.py` does it and prints PASS or FAIL for each check; its output is `timeline.txt`.
- **[inference]**: a reading that fits the lines but that no line proves. Each has the exact check
  for the rehearsal (section 9).
- **[unknown]**: nothing in the files decides it.

- Commit: `a436648`. `src/` and `deploy/` had no uncommitted changes (`git status` at the time of
  writing). `docs/presentation/demo.md` was being edited at the same time; no number in this file comes from it.
- The server code in `/opt/busvpn/venv` is byte for byte `src/busvpn` of that commit (`diff -rq` empty), and
  `/opt/busvpn/server-net.sh` equals `deploy/server-net.sh`. Both read on 2026-12-22 about 12:25. The
  client VM's installed code was **not** compared; its log lines have the wording of `src/busvpn/client.py`
  of this commit.
- Re-run the arithmetic: `.venv/bin/python -I -B evidence/2026-12-22-t24-cable-cut/timeline.py > timeline.txt`
  (exit code 0: 17 checks pass). Three deliberate changes of a copy of `raw/` (the server's packet count,
  the "69", the "71") each turned the matching checks red; the copies were deleted.

## 1. Result in short

- **[measured]** Both sides ended the session after 15 s of silence, the client at 12:02:25.436 and the
  server at 12:02:25.439. The client kept `tun0` and its routes, tried five times (four `timed out`, each
  10.0 s long, the fifth worked) and was connected again at 12:03:36.585, 2.9 s after NetworkManager
  reported the carrier of `enp0s8` back.
- **[computed]** "connected again after 71 s" counts from "connection lost", not from the cut. From the
  last frame to the reconnect it is 86.149 s.
- **[measured]** 83 pings (seq 17 to 99) got no answer, ping 100 was answered at once. The counters of both
  sides agree. 14 + 69 = 83: 14 packets went into the dead connection and 69 waited in the queue of
  `tun0` and were thrown away.
- **[measured]** The D33 route watch did **not** end the client, although NetworkManager took the address
  of `enp0s8` away and set it again (its connected route with it, **[inference]**: no route table was captured).
- **[inference]** The `timed out` of the attempts comes from the default route on `enp0s3`
  (section 8a). **[inference]** Whether a restore during a running attempt connects early, and from which
  source address, is open (section 8b). The demo's planned cut of 20 to 25 s falls in that case when the restore is before 23 s.
- Not shown: "no leak" during this cut (no capture, section 8c).

## 2. Set-up and origin of the files

| | |
| :- | :- |
| Server | VM `BUS-server`, 192.168.56.10 on `enp0s8` (host-only), `enp0s3` on the home LAN 192.168.1.0/24. Deployed units `busvpn-server.service` (listens on 192.168.56.10:8443) and `busvpn-lan.service`, started 11:49:27 (`raw/server-journal.txt` lines 2 to 8), stopped 12:07:23 (`raw/server-journal-stop.txt`, not about 12:05 as was first assumed) |
| Client | VM `BUS-client`, 192.168.56.20 on `enp0s8`, NetworkManager with the static profile `hostonly`; default route on `enp0s3` (192.168.1.0/24). Started by hand at 12:01:03: `sudo /opt/busvpn/venv/bin/busvpn client --config /etc/busvpn/client.toml` (`raw/client-terminal1.txt` line 1) |
| The cut | On the host, in PowerShell: `VBoxManage controlvm BUS-client setlinkstate2 off`, later `... on` (`raw/host-powershell.txt`). It works like a virtual cable on adapter 2 of the client |
| Traffic | `ping -O 10.10.20.2` on the client (`raw/client-terminal2.txt`), through the tunnel to the demo LAN |
| NetworkManager | 1.52.1 on this (server) VM. The client's version and its `NetworkManager.conf` were not recorded; the client is assumed to have the same Debian 13 packages |

| File in `raw/` | What it is | Lines | sha256 (first 16) |
| :- | :- | -: | :- |
| `client-terminal1.txt` | the VPN client's terminal | 23 | `785c6d7207ac1f58` |
| `client-terminal2.txt` | `ping -O 10.10.20.2` | 151 | `1ba4fe7e60215310` |
| `client-terminal3.txt` | `ip -br addr` and `nmcli` during the cut; `ip -br addr` and the NetworkManager journal after it | 30 | `8e2837183c7638bf` |
| `host-powershell.txt` | the two VBoxManage commands (they printed nothing) | 2 | `955b1b3045ab1d1c` |
| `server-journal.txt` | `sudo -n journalctl -u busvpn-server.service -u busvpn-lan.service ...` (the command is line 1), read from journald on 2026-12-22 about 12:21 | 12 | `b5759af171ba3851` |
| `server-journal-stop.txt` | the same units, 12:04:21 to 12:21:00, only to date the stop of the units | 10 | `19f5385f908d7c7d` |

**How the client and host files were made.** The terminal output was pasted as text and written
to these files line for line. They are second-hand copies, not terminal logs, and they have
no host timestamps. `client-terminal2.txt` was rebuilt from the paste; it is stated that the text is
identical and that the paste's own summary gives 60 replies. The file passes the checks that do not
depend on it: ping's own statistics line (line 150) says 60 received and the file has 60 replies, and the
packet counters of the two VPN programs (which come from other files) give 16 + 7 and 44 replies, see
section 4. The server journal is first-hand (journald).

**What was not captured.** No tcpdump on either VM. No `ip route get 192.168.56.10` and no `ip route`
during the cut. No exact time of the `off` and the `on` command, and no start time of the ping (it ran
without `-D`). The first command of `client-terminal3.txt` was run during the cut ("about 10 s into the
cut" is a note of whoever copied the files; the file has no time). Its output (`enp0s8 DOWN`, no address, `unavailable`) is
only possible after 12:02:18.816, when NetworkManager made the state `unavailable`. The second command
ran after 12:04:20.162, the last line of its journal output.

## 3. Reference point t = 0

**T0 = 12:02:10.436 (client clock), [computed]:** the client ends a session when nothing has arrived for
`DEAD_AFTER = 15.0 s` (`src/busvpn/session.py:28`, test in `:61-65`), and its loop sleeps exactly until
`last_received + DEAD_AFTER` (`:74`). The client logged "connection lost" at 12:02:25.436
(`raw/client-terminal1.txt:8`), so the last frame from the server arrived at T0 (to within a few milliseconds). The server's own
detection (`raw/server-journal.txt:10`, 12:02:25.439) puts the last frame from the client at 12:02:10.439.

**What T0 is.** The last frame from the server was the reply to ping 16, which is the last answered ping
(`raw/client-terminal2.txt:18`); frames of any kind count (`src/busvpn/link.py:307-309`), but after ping 16
the next frame of the server would have been the reply to ping 17 (a KEEPALIVE comes only after 5 s without any
frame sent, `session.py:27`). So **the cut happened after
T0 and before ping 17 reached the server**. The server sent 23 packets to the client and the client got 23
(`raw/server-journal.txt:10`, `raw/client-terminal1.txt:7`): no packet of the server was lost, so a reply to
ping 17 does not exist, which means that request 17 never arrived. Ping 17 was sent one ping interval after
ping 16.

**How good is it.** The cut lies between T0 and about T0 + 1.0 s to 1.06 s [computed from the ping
interval, section 6]. T0 itself is good to a few milliseconds: the loop wakes up at the last frame plus 15 s, and the server's own
figure differs by 3 ms (the cause of those 3 ms was not examined). So every "time since the cut" below, counted from T0, is too long by 0 to
about 1 s. The real `off` command is not in any file.

## 4. Timeline

t is in seconds since T0. Clock times are the clock of the VM that wrote the line; the client and the
server agree to 3 ms at the moment of the detection (a sign that both VMs are well synchronised, not a proof).
Everything in "How" is [computed] by `timeline.py`, see `timeline.txt`.

| t (s) | Clock | Event | Source | How |
| -: | :- | :- | :- | :- |
| 0.000 | 12:02:10.436 | last frame from the server = reply to ping 16 | `client-terminal1.txt:8`, `client-terminal2.txt:18` | 12:02:25.436 minus 15 s |
| 0.003 | 12:02:10.439 | last frame from the client at the server | `server-journal.txt:10` | 12:02:25.439 minus 15 s |
| 0 to about 1 | unknown | **the cut** | | after T0, before ping 17 arrived (section 3) |
| about 1 | unknown | ping 17 sent, the first without an answer | `client-terminal2.txt:19` | not timed |
| 8.380 | 12:02:18.816 | NetworkManager: `enp0s8` activated -> unavailable (reason `carrier-changed`) | `client-terminal3.txt:18` | epoch 1797937338.8159 minus T0 |
| 15.000 | 12:02:25.436 | client: session ended, "connection lost: nothing has arrived from the server for 15 s"; `tun0` and routes stay; next attempt in 1 s | `client-terminal1.txt:7-9` | logged |
| 15.003 | 12:02:25.439 | server: session ended, "nothing has arrived from the client for 15 s" | `server-journal.txt:10` | logged |
| 16.000 | 12:02:26.436 | attempt 1 starts | | 12:02:25.436 + 1 s pause |
| 26.012 | 12:02:36.448 | attempt 1 failed, `timed out`; 10.012 s long; next pause 2 s | `client-terminal1.txt:10-11` | |
| 28.012 | 12:02:38.448 | attempt 2 starts | | 12:02:36.448 + 2 s |
| 38.026 | 12:02:48.462 | attempt 2 failed, `timed out`; 10.014 s; next pause 4 s | `client-terminal1.txt:12-13` | |
| 42.026 | 12:02:52.462 | attempt 3 starts | | + 4 s |
| 52.041 | 12:03:02.477 | attempt 3 failed, `timed out`; 10.015 s; next pause 8 s | `client-terminal1.txt:14-15` | |
| 60.041 | 12:03:10.477 | attempt 4 starts | | + 8 s |
| 70.139 | 12:03:20.575 | attempt 4 failed, `timed out`; **10.098 s**; next pause 16 s | `client-terminal1.txt:16-17` | |
| 83.205 | 12:03:33.641 | NetworkManager: `enp0s8` carrier: link connected | `client-terminal3.txt:19` | |
| 83.213 | 12:03:33.650 | `hostonly` activation: config -> ip-config (the profile was started by NetworkManager's own policy at 33.648) | `client-terminal3.txt:21-25` | |
| 83.374 | 12:03:33.810 | ip-config -> ip-check: the address and the route are set (reading of the state names, section 8a) | `client-terminal3.txt:26` | |
| 83.418 | 12:03:33.854 | `hostonly` activated | `client-terminal3.txt:27-29` | |
| 86.139 | 12:03:36.575 | attempt 5 starts | | 12:03:20.575 + 16 s |
| 86.145 | 12:03:36.581 | server: session started, `'bus-client' from 192.168.56.20:32936`, TLSv1.3 | `server-journal.txt:11` | |
| 86.148 | 12:03:36.584 | client: "69 packets were thrown away that waited for the tunnel" | `client-terminal1.txt:18` | |
| 86.149 | 12:03:36.585 | client: "connected again after 71 s without a tunnel" | `client-terminal1.txt:19` | login finished within 9 ms of the start of attempt 5 |
| about 86.15 | | ping 100 answered, 1.71 ms; the first reply since ping 16 | `client-terminal2.txt:102` | |
| 129.717 | 12:04:20.153 | user stops the client with Ctrl+C: session 2 ended (44 and 44 packets); `tun0` closed at 12:04:20.175 (t 129.739); "The VPN has stopped: traffic for 10.10.10.0/24, 10.10.20.0/24 is not protected now" | `client-terminal1.txt:20-23`, `server-journal.txt:12` | |
| after 129.7 | | pings 144 and 145 (and 146, which ping did not report) get no answer while ping still runs | `client-terminal2.txt:146-147`, `:150` | 146 sent, 60 received: 86 unanswered = 83 + 3 |

Derived values, all [computed]:

- Pings without a reply: from T0 (last reply) to the first reply of ping 100: **86.149 s** (the last 2 ms
  are the round trip of ping 100). With the cut up to 1 s after T0, the tunnel was cut for about 85.1 to
  86.1 s as far as the pings are concerned.
- Carrier down in NetworkManager's view: 12:02:18.816 to 12:03:33.641 = 74.825 s. The carrier came back
  at 83.205 s, so **the cut lasted about 82.2 to 83.2 s, not the 20 to 25 s of the demo plan**; the `on` command preceded the
  carrier event by an unknown time, so the real cut was a little shorter.
- Carrier back to the reconnect: 12:03:33.641 to 12:03:36.585 = 2.944 s; address set (ip-check) to reconnect
  2.775 s. The reconnect waited for the end of the 16 s pause, not for the network: the carrier came back 2.93 s
  before attempt 5 started (86.139 - 83.205).
- Detection after the cut: 15.0 s after T0, so about 14 to 15 s after the cut.
- Session 1 lasted 82.172 s at the client and 82.203 s at the server; both logs say 1 min 22 s, which
  includes the 15 s of silence.

**Attempt table** [computed from the log times and the pauses of the code]:

| Attempt | Pause before it | Start | End | Duration | Pause after it |
| -: | -: | :- | :- | -: | -: |
| 1 | 1 s | 12:02:26.436 | 12:02:36.448 failed | 10.012 s | 2 s |
| 2 | 2 s | 12:02:38.448 | 12:02:48.462 failed | 10.014 s | 4 s |
| 3 | 4 s | 12:02:52.462 | 12:03:02.477 failed | 10.015 s | 8 s |
| 4 | 8 s | 12:03:10.477 | 12:03:20.575 failed | 10.098 s | 16 s |
| 5 | 16 s | 12:03:36.575 | succeeded within 9 ms (before 12:03:36.584) | up to 0.009 s | none (connected) |

The start of an attempt is not logged; it is the time of "next attempt in X s" plus X (`client.py:267-268`).
The first three attempts lasted `CONNECT_TIMEOUT` plus 12 to 15 ms; **attempt 4 lasted 98 ms more
than the time-out, and nothing in the files explains it [unknown]**. No file records another event at that time;
it was not removed from any figure.

**Counters** [measured; the sums are computed]. Every counted packet is 84 bytes (an ICMP echo of the default
ping size: `3108 = 37 x 84`, `1932 = 23 x 84`, `3696 = 44 x 84`).

| | to the peer | from the peer |
| :- | -: | -: |
| session 1, client (`client-terminal1.txt:7`) | 37 | 23 |
| session 1, server (`server-journal.txt:10`) | 23 | 23 |
| session 2, client (`client-terminal1.txt:20`) | 44 | 44 |
| session 2, server (`server-journal.txt:12`) | 44 | 44 |

- Session 2 is pings 100 to 143: 44 packets each way, and 44 replies in the file (lines 102 to 145).
- Session 1: the server received 23 and the client sent 37, so **14 packets went into the connection after the
  server had stopped receiving** [computed]. They are pings 17 to 30 if the 69 that waited are the later
  ones (the order of the two groups cannot be checked in the files). The 23 are the 16 pings of this file plus 7
  packets from before the ping of terminal 2 was started (not recorded; probably an earlier ping).
- **69** packets waited in the queue of `tun0` and were thrown away at the reconnect
  (`client-terminal1.txt:18`). The kernel queue holds 500 (`src/busvpn/link.py:42`), so nothing was lost by overflow.
- 14 + 69 = 83 = the number of pings without an answer in the gap. Every unanswered ping of the gap is
  accounted for inside the tunnel path (the socket or the queue of `tun0`).

## 5. What the code says, and the log against it

The client code is `src/busvpn/client.py` at `a436648`.

| Fact | Where | Check against the log |
| :- | :- | :- |
| Connect time-out 10.0 s | `client.py:87` `CONNECT_TIMEOUT = 10.0`; used in `_tcp_connect` at `:356` (`_wait(watch, CONNECT_TIMEOUT, sock, EVENT_WRITE)`), a `TimeoutError` at `:357`, reported as "timed out" at `:323` and as "cannot reach the server ..." at `:324` | four attempts: 10.012, 10.014, 10.015, 10.098 s |
| Handshake and WELCOME limits | `client.py:88-89`, 10.0 s each | not reached: the TCP connect failed every time |
| First pause and cap | `client.py:92-93`: `RETRY_FIRST = 1.0`, `RETRY_LONGEST = 30.0` | |
| Sequence of the pauses | `client.py:132-143` (`Backoff.next` returns the pause and doubles it, at most 30) and `:266-268` | 1, 2, 4, 8, 16 in the log; the next ones would be 30, 30 |
| The pause comes before every attempt, also the first | `client.py:265-271`: `pause = backoff.next()`, `_wait(watch, pause)`, then `_log_in` | the failed-attempt lines come 11.012, 12.014, 14.015, 18.098 s after the previous line (pause + attempt) |
| What "N" in "connected again after N s" counts | `client.py:222` `interrupted = time.monotonic()`, taken when `_carry` has returned, before the warning (`:221-228`); `:234-237` prints `time.monotonic() - interrupted` with `%.0f` after `_reconnect` and `discard_queued` (`:229-233`) | 12:03:36.585 - 12:02:25.436 = 71.149 s -> "71". **Confirmed: N is the time from "connection lost" to the reconnect. It does not include the 15 s of detection before it** (from T0 it is 86.149 s) |
| Silence limit | `session.py:27-28` (`KEEPALIVE_INTERVAL = 5.0`, `DEAD_AFTER = 15.0`), `:57-65`, `:67-77`; `link.py:299-315`, message at `:311-314` | 15 s on both sides, 3 ms apart |
| Thrown-away packets | `link.py:267-277` (`discard_queued`, at most `MAX_DISCARD = 1000`, `:42`); `client.py:232-233` | 69 |
| The D33 watch reacts to link and route events | `routes.py:168-173` (the groups `RTMGRP_LINK`, `IPV4_ROUTE`, `IPV4_RULE`; addresses are left out because a new address brings a route), `:258-268` (`poll`), `:148-167` (the check) | see section 7 |

## 6. Ping is not a clock

`ping` sends one probe about every second, but not exactly: on this server VM (Debian 13, iputils
20240905) 40 probes to 127.0.0.1 took a mean gap of 1.0245 s (`checks/ping-pace-server-vm.txt`, min 1.010 s, max 1.057 s; a check
made afterwards on the **server** VM, not on the client VM and not during the test. Two earlier runs of the
same command on the same VM, not saved, gave 1.0234 s for 31 probes and 1.0249 s for 40). The log lines of this test allow even less than a constant gap [computed]:

- from the reply of ping 16 (T0) to the first probe after the reconnect (ping 100): 84 gaps took more than
  86.148 s, so a mean gap above 1.0256 s;
- from ping 100 to ping 143 (44 packets in session 2, the client stopped at 12:04:20.153): 43 gaps took less
  than 43.569 s, so a mean gap below 1.0132 s.

So the gap was not constant. The cause is **[unknown]**. Therefore no sequence number was converted into a clock time in this file;
only log lines are used as anchors. The bound "ping 17 was sent about 1.0 to 1.06 s after T0" uses the
gap of 1.0 to 1.06 s (the range seen on the server VM) and nothing finer. The next run should use `ping -D` (section 9, check C5).

## 7. Measured: the D33 route watch did not end the client

- **[measured]** `raw/client-terminal1.txt` lines 8 to 19 (12:02:25 to 12:03:36) have no line of the route
  watch: none of "a policy rule was added", "The VPN has stopped" or "cannot route". The client went on with
  attempts. During the same time NetworkManager took `enp0s8` down at 12:02:18.816 and activated it again at
  12:03:33.854 (`client-terminal3.txt:18-29`), and the address was missing during the cut and back after it
  (`client-terminal3.txt:2` and `:5`).
- **[measured]** The server journal matches the client: the session ended in the same second
  (12:02:25.439 against .436), a new session started in the same second as "connected again"
  (12:03:36.581 against .585), and the counters agree (section 4).
- **[inference]** The watch probably did run its checks, because the code reacts to every link and route
  event (`routes.py:168-173`), and found nothing of ours changed: it watches 10.10.10.0/24 and 10.10.20.0/24
  (`client-terminal1.txt:5`) and the changed route was the connected route of 192.168.56.0/24. At INFO level
  a passed check writes nothing, so the file cannot show it. Check C7.
- Consequence for the demo script: the table row "client ends by itself: `a policy rule was added`,
  `RouteError` or `The VPN has stopped`" did not happen in this run. The fear "NetworkManager may drop the
  address and the route" came true (the address was gone) and was harmless for the VPN.

## 8. Inferences

### 8a. Why `timed out` and not `Network is unreachable` [inference]

- **Reading:** NetworkManager removed 192.168.56.20/24 from `enp0s8` when the carrier was lost, and the
  kernel removes the connected route 192.168.56.0/24 together with the last address of that network. The
  connect to 192.168.56.10:8443 then went out by the default route on `enp0s3`, towards the home router,
  with a source address of `enp0s3`. The SYN gets no answer (the router was not examined; for `connect()` to end earlier it would have to
  send a reset or an ICMP error), so `connect()` waits for the whole 10 s.
- **What supports it:** the attempts lasted the whole time-out (4 of 4); with no route at all the kernel
  answers `connect()` at once with `Network is unreachable` (ENETUNREACH), the attempt would last
  milliseconds and the pauses would run through 1, 2, 4, 8, 16 s without the 10 s in between. The address was
  gone (`client-terminal3.txt:2`). **What is not shown:** the route table, the route of the SYN and the
  source address. The ip-check reading (the address is set when NetworkManager says `ip-check`) is also
  inferred from the names of the states.
- **Check at the rehearsal (C1, C2):** during the cut, 10 s or more after it, on the client:
  `ip -br addr show enp0s8; ip route; ip route get 192.168.56.10` and `sudo tcpdump -ni enp0s3 'tcp port 8443'`.
  Expected if the reading is right: no address on `enp0s8`, no 192.168.56.0/24 route,
  `192.168.56.10 via 192.168.1.1 dev enp0s3 src 192.168.1.x`, and SYNs from 192.168.1.x to 192.168.56.10:8443 at
  the start of each attempt, repeated 1, 3 and 7 s later. **The reading is wrong if** `ip route get` prints
  `Network is unreachable`, or if the SYNs are not on `enp0s3`.

### 8b. A restore during a running attempt [inference, open]

**The question.** An attempt that starts while the address is missing picks its source address (192.168.1.x) when
`connect()` is called, and the kernel keeps it for the whole connection. If the cable comes back inside that
attempt, a SYN that the kernel sends again (1, 3 and 7 s after the first one) is routed again, now by the
returned route 192.168.56.0/24 through `enp0s8`, but still with the source address 192.168.1.x. Whether the server answers it and
the connection is made decides whether the client is back at the next SYN (column (b) of the table in
section 9) or only at the next attempt (column (a)). That the source address stays fixed after `connect()`
is how Linux TCP works as far as we know; it was **not tested here**.

**What the code and the rules say about the server** (files read; nothing was run on the live firewall):

- `deploy/server.toml:8` `listen = "192.168.56.10"`, and `src/busvpn/server.py:109-111` binds
  `socket.create_server((listen, port), family=AF_INET)`. That binds an **address**, not an interface and not a source: there is no
  `SO_BINDTODEVICE` anywhere in `src/` or `deploy/` (grep). A listening socket bound to 192.168.56.10
  accepts a SYN to 192.168.56.10:8443 from any source address on any interface, as far as the IP stack
  delivers it. The comment at `deploy/server.toml:6-7` ("Only the host-only network (enp0s8) reaches
  the VPN port. The home LAN ... does not.") is true because 192.168.56.10 is not routed from the home LAN,
  not because the program or the firewall forbids it.
- The nftables table `ip busvpn` (`deploy/server-net.sh:91-114`) has `policy accept` on its `input` chain.
  Its rules concern only `iifname tun0` (accept replies, accept ping, drop the rest) and
  `ip daddr 10.10.10.1 iifname != { tun0, lo }` (drop). No rule looks at TCP port 8443 or at a source
  address. The `notrack_in` chain (`:91-96`) only removes everything but the tunnel from connection tracking; it drops nothing.
  **So the table does not stop a SYN from 192.168.1.x to 192.168.56.10:8443, and it does not let it in
  either: it is not involved.** Whether another table on the server VM exists at 12:03 is **not
  recorded** (an earlier check found an empty ruleset on the system before `up`, but no file of this evidence holds it).
- Reverse-path filtering on the server VM (read now, units stopped): `rp_filter` is 0 for `all` and 2
  (loose) for `enp0s8` and `enp0s3` (`/proc/sys/net/ipv4/conf/*/rp_filter`, 2026-12-22 about 12:25). Loose
  mode accepts a source address that is routable by any interface, so 192.168.1.x arriving on `enp0s8`
  would pass. The client VM's value was not read.
- The server answers to the source address: the SYN-ACK would go to 192.168.1.x, and the server's route to
  192.168.1.0/24 is on `enp0s3` (the server's own address 192.168.1.33/24 was read at 12:25, but the route
  at 12:03 was not recorded). It would arrive at the client on `enp0s3`, so the path would be asymmetric: the SYN
  through `enp0s8`, the SYN-ACK through `enp0s3`. This is the part that depends most on the set-up of the two VMs on the home LAN.
- **What the server logs:** a connection that is accepted and does not finish the TLS handshake within 10 s is
  written at INFO: "connection from ADDR closed: no TLS handshake within 10 s" (`server.py:272-275`, `_close`
  defaults to INFO at `:405-410`; at most 10 such lines in 5 s, `:59-60`). A peer that resets or leaves before the
  login is written only with `-v` (`server.py:293-296`, DEBUG). A login is written with the peer address
  (`server.py:344-351`): `session started: 'bus-client' from X:port`.
  **[measured]** The journal has no "connection from ... closed" line between 12:02:25 and 12:03:36
  (`server-journal.txt:10-11`): no connection of attempts 1 to 4 was accepted and then stalled.
  **[inference]** the SYNs of attempts 1 to 4 did not reach the listener, which fits 8a; a connection
  that ended at DEBUG level would be invisible. **[measured]** The first session came from
  `192.168.56.20:50390` and the second from `192.168.56.20:32936` (`server-journal.txt:9` and `:11`). In this
  run the restore fell in the pause before attempt 5 (table, row 83.4), so attempt 5 had the address from the
  start and nothing was learned about (b).
- **Also true for the threat model [inference, not tested]:** the sentence "the home LAN does not reach the VPN port" in
  `deploy/server.toml` holds only as long as nobody on the home LAN routes 192.168.56.10 to the server's `enp0s3`.
  mTLS still decides who gets in; this is about the claim in the comment.

**Check at the rehearsal (C3):** restore the cable inside attempt 1, 17 to 22 s after the cut (from 23 s on, the
two readings give the same result, section 9), with the captures of C2 on the
client (`-ni any 'tcp port 8443'`) and on the server (`sudo tcpdump -ni any 'tcp port 8443'`), and read
`journalctl -u busvpn-server.service -n 5`. Under (a) the login comes from 192.168.56.20 at the start of attempt 2
(about 28 s after the cut), with "connected again after 13 s". Under (b) it comes earlier, with
"connected again after" 8 s or less, and the line `from 192.168.1.x:port` shows the odd source address. Also do it once with
the restore 23.5 to 25.5 s after the cut: there the outcome is the same under both readings.

### 8c. Security meaning [inference, with a lab reference]

- **[inference]** During the cut only the connection attempts to the server's own address left by the default
  route (they are the traffic that fails with `timed out`). Traffic for 10.10.10.0/24 and 10.10.20.0/24 was
  not sent: `tun0` and its routes stayed (`client-terminal1.txt:8`, and `closed TUN device tun0` only at `:21`), and
  the client does not read `tun0` while it has no connection (`client.py:257-275` never reads it; the only read is `discard_queued` at `:232`).
- **What the counters show [computed]:** the 83 pings without an answer are 14 + 69 inside the tunnel path
  (section 4). No ping is left over that could have left by another way. This relies on the
  assumption that the 69 thrown-away packets are the pings of this run (the sizes of all counted packets
  are 84 bytes, and no other traffic is known).
- **What this does not show:** no capture was made, so the test does **not** show "no leak". An unanswered
  ping is the same observation with and without a leak, because 10.10.20.2 is not reachable from the home
  LAN either. The no-leak claim rests on the earlier lab evidence: `evidence/2026-12-20-t17a-robustness-tests/`
  (**lab**: namespaces on one kernel, the WAN cut with `tc netem`; the test
  `tests/integration/test_reconnect.py::test_a_wan_cut_ends_both_sessions_nothing_leaks_and_the_tunnel_returns_after_the_repair`,
  lines 88 to 192, counts private addresses on the WAN with a positive control; 5 of 5 runs passed, see that
  README). That lab cut leaves the client's own address and route in place, so it did **not** cover what
  this run had: an address and a route that disappear and come back. A capture on `enp0s3` during this kind of cut is check C9.
- **[inference]** After the client was stopped at 12:04:20.153, `tun0` and its route were gone and pings 144
  to 146 went by the default route, in the clear (F1, `client-terminal1.txt:23`: "is not protected now").
  The only observation is that they got no answer; nothing was captured.

## 9. The model for the demo, and the checks for the rehearsal

**Computed from the code and one observed run, not measured for each value.** `timeline.py` section 7.

- R is the moment when the address and the route of `enp0s8` are back, in seconds **since T0**. The true cut was
  0 to about 1 s after T0, so against the true cut R is smaller by that much. The `on` command comes before R by an
  unknown time (in this run the carrier event came 0.169 s before ip-check).
- Attempts 1 to 4 use the lengths of this run. Later attempts last `CONNECT_TIMEOUT`, 10.0 s.
- **Assumption:** an attempt that starts while the address is missing lasts the whole time-out. In this run
  all four did (10.012, 10.014, 10.015, 10.098 s, `client-terminal1.txt:10,12,14,16`).
- (a): the attempt that is running at R fails at its time-out. (b): the next SYN that the kernel sends after R
  gets through; SYNs go 1, 3 and 7 s after the start of the attempt (Linux's initial retransmission timeout of 1 s,
  doubling; **not observed here**). Rows marked **inside** are the windows of the open question 8b.
- The model assumes a ping (or other traffic) running at the cut. With an idle tunnel the last frame is up to 5 s before the cut
  (KEEPALIVE every 5 s), the 15 s run out earlier, and all times in the table move earlier by the same amount.
- R below 15 s: the client has not given up yet. If TCP delivers a frame after R and before t = 15.0 s, the
  session goes on and nothing reconnects; if not, the row for 15 s applies. Which of the two happens depends on
  the retransmission timers of the two TCP connections, which are **not modelled** and not observed.

| Window of R (s) | Where | Connected again at (a) | N (a) | Wait after R (a) |
| :- | :- | -: | -: | -: |
| below 15.0 | the client has not noticed yet | see above | | |
| 15.0 to 16.0 | pause before attempt 1 | 16.0 | 1 | 0 to 1.0 s |
| 16.0 to 26.0 | **inside attempt 1** | 28.0 | 13 | 2.0 to 12.0 s |
| 26.0 to 28.0 | pause before attempt 2 | 28.0 | 13 | 0 to 2.0 s |
| 28.0 to 38.0 | **inside attempt 2** | 42.0 | 27 | 4.0 to 14.0 s |
| 38.0 to 42.0 | pause before attempt 3 | 42.0 | 27 | 0 to 4.0 s |
| 42.0 to 52.0 | **inside attempt 3** | 60.0 | 45 | 8.0 to 18.0 s |
| 52.0 to 60.0 | pause before attempt 4 | 60.0 | 45 | 0 to 8.0 s |
| 60.0 to 70.1 | **inside attempt 4** | 86.1 | 71 | 16.0 to 26.1 s |
| 70.1 to 86.1 | pause before attempt 5 | 86.1 | 71 | 0 to 16.0 s |
| 86.1 to 96.1 | **inside attempt 5** (it started without an address) | 126.1 | 111 | 30.0 to 40.0 s |

Window edges are the starts and ends of the attempts of this run (`timeline.txt`, section 7); N is
(a) minus 15.0, the way the code counts it (section 5). Examples of single values:

| R (s) | Where R falls | (a) at | (a) after R | (a) N | (b) at | (b) after R |
| -: | :- | -: | -: | -: | -: | -: |
| 10.0 | before the silence limit | not modelled | | | | |
| 15.0 | pause before attempt 1 | 16.0 | 1.0 | 1 | 16.0 | 1.0 |
| 17.0 | **inside** attempt 1 | 28.0 | 11.0 | 13 | 19.0 | 2.0 |
| 20.0 | **inside** attempt 1 | 28.0 | 8.0 | 13 | 23.0 | 3.0 |
| 23.0 | **inside** attempt 1 | 28.0 | 5.0 | 13 | 28.0 | 5.0 |
| 25.0 | **inside** attempt 1 | 28.0 | 3.0 | 13 | 28.0 | 3.0 |
| 27.0 | pause before attempt 2 | 28.0 | 1.0 | 13 | 28.0 | 1.0 |
| 30.0 | **inside** attempt 2 | 42.0 | 12.0 | 27 | 31.0 | 1.0 |
| 38.0 | **inside** attempt 2 | 42.0 | 4.0 | 27 | 42.0 | 4.0 |
| 40.0 | pause before attempt 3 | 42.0 | 2.0 | 27 | 42.0 | 2.0 |
| 44.0 | **inside** attempt 3 | 60.0 | 16.0 | 45 | 45.0 | 1.0 |
| 52.0 | **inside** attempt 3 | 60.0 | 8.0 | 45 | 60.0 | 8.0 |
| 55.0 | pause before attempt 4 | 60.0 | 5.0 | 45 | 60.0 | 5.0 |
| 62.0 | **inside** attempt 4 | 86.1 | 24.1 | 71 | 63.0 | 1.0 |
| 70.0 | **inside** attempt 4 | 86.1 | 16.1 | 71 | 86.1 | 16.1 |
| 80.0 | pause before attempt 5 | 86.1 | 6.1 | 71 | 86.1 | 6.1 |
| **83.4 (this run)** | pause before attempt 5 | **86.1 (observed 86.149)** | 2.8 | **71 (observed 71)** | 86.1 | 2.8 |
| 88.0 | **inside** attempt 5 | 126.1 | 38.1 | 111 | 89.1 | 1.1 |
| 90.0 | **inside** attempt 5 | 126.1 | 36.1 | 111 | 93.1 | 3.1 |

(`timeline.txt` has 27 rows; the others, 14, 16, 26, 28, 42, 60, 71 and 86, are boundary cases.)

- **Longest wait after R for R from 15 to 90 s:** (a) 40.0 s, (b) 19.1 s. The 40 s is the end of a 30 s pause plus
  a 10 s attempt (a restore just after attempt 5 started); it agrees with the earlier estimate of "about 40 s"
  (made before this test; the estimate is not kept in the evidence).
- **The planned cut of 20 to 25 s** (restore at about 20 to 25 s) lands inside attempt 1. Under (a) the client is
  back 28.0 s after T0, "connected again after 13 s", 3 to 8 s after the restore. Under (b) it can be sooner:
  at 17.0 s for R before 17.0, at 19.0 s for R from 17.0 to 19.0, at 23.0 s for R from 19.0 to 23.0 (R = 20 gives
  23.0). For R from 23.0 to 26.0 the last SYN of the attempt (at 23.0 s) is already gone and (a) and (b) are the
  same, 28.0 s. Either way it is back within about 28 s of the cut.
  If the SYNs really go 1, 3 and 7 s after the start of the attempt, **a restore 23.5 to 25.5 s after the cut
  (a window of 2 s, in the middle of the 3 s of R from 23.0 to 26.0) has one outcome under both readings: back at about 28 s,
  "connected again after 13 s"**. R = 20 to 22 is the case that tells (a) from (b).
- **Deterministic windows** (no open question): R from 26.0 to 28.0 s (back at 28.0 s), 38.0 to 42.0 s (42.0 s),
  52.0 to 60.0 s (60.0 s), 70.1 to 86.1 s (86.1 s, this run). The first one is only 2 s wide, which is less than the
  uncertainty of T0 and of the `on` command.

### Checks for the rehearsal

| | Where | Command or action | Decides |
| :- | :- | :- | :- |
| C1 | client, during the cut, 10 s or more after it | `ip -br addr show enp0s8; ip route; ip route get 192.168.56.10` | 8a: address gone, no 192.168.56.0/24 route, the SYNs go by `enp0s3`. Wrong if `Network is unreachable` |
| C2 | client | `sudo tcpdump -ni any -e 'tcp port 8443'` for the whole cut | 8a, 8b: SYNs on `enp0s3` from 192.168.1.x at the start of each attempt, repeats at +1, +3, +7 s; what leaves `enp0s8` after the restore, and with which source |
| C3 | server | `sudo tcpdump -ni any 'tcp port 8443'` and `journalctl -u busvpn-server.service -n 5` after the reconnect | 8b: the source of the new login (192.168.56.20 or 192.168.1.x). Do it with R inside attempt 1 (17 to 22 s after the cut) and once with R in the quiet part (23.5 to 25.5 s) |
| C4 | host and both VMs | in PowerShell `Get-Date -Format HH:mm:ss.fff` right before each VBoxManage command; on both VMs `date +%T.%N` and `timedatectl` (clock sync) | the real time of `off` and `on`: fixes T0 and R (section 3) |
| C5 | client | `ping -D -O 10.10.20.2` | a timestamp per reply: no more conversion of sequence numbers (section 6) |
| C6 | client | `NetworkManager --version`, `NetworkManager --print-config \| grep -i carrier`, `sudo ip -ts monitor link address route` during the cut, `sudo journalctl -u NetworkManager -o short-precise` | the 1.3 to 2.4 s between the cut and the carrier event that no source explains (below), and the NetworkManager version and configuration of the client |
| C7 | client | start with `sudo busvpn -v client --config /etc/busvpn/client.toml` (`-v` is a global option, `cli.py:60-65`) | section 7: "routes checked" lines show that the D33 watch ran and found nothing |
| C8 | server | `sudo nft list ruleset` while the units run; `cat /proc/sys/net/ipv4/conf/{all,enp0s8}/rp_filter` on both VMs | 8b: no other table with a drop rule; the rp_filter of the client |
| C9 | client | during the cut, `sudo tcpdump -ni any -e 'net 10.10.10.0/24 or net 10.10.20.0/24'` (only `tun0` may appear in the interface column), and at the end the positive control: stop the client and watch the ping appear on `enp0s3` | 8c: the leak evidence that this run lacks. A zero means nothing without the control |
| C10 | host or client | repeat the run at least five times with the same cut length and report median and spread | this file has one run |

### The gap between the last frame and the carrier event

T0 to the NetworkManager line `activated -> unavailable (carrier-changed)` is **8.380 s** [computed]. The true cut was
0 to about 1 s after T0, so the cut-to-NetworkManager time was about 7.3 to 8.4 s. What is **documented**
(`NetworkManager.conf(5)` of 1.52.1, key `carrier-wait-timeout`, read on this VM, and the same text on
networkmanager.dev): "The default is 6000 milliseconds. ... When the device loses carrier, NetworkManager does not
react immediately. Instead, it waits for this timeout before considering the link lost." That explains 6 s
**if** the client has the default, which was not read. The remaining **1.4 to 2.4 s is [unknown]**: nothing in the
files says how long VirtualBox and the guest driver need to report the lost link to the kernel. Check C6
(`ip -ts monitor link`) measures it. No other cause is claimed here.

## 10. What the demo script should take from this

These are facts from this run, not a revision of the script.

- Step E5: "connected again after N s" does **not** contain the 15 s of detection. N is counted from "connection lost" (`client.py:222`); here
  N was 71 and the time from the last frame was 86.149 s. Session `lasted` lines do contain the 15 s.
- Step E3: the reason of the failed attempts was `timed out`, after 10.0 s each. Attempt 1 failed
  11.0 s after "connection lost" (1 s pause + 10.012 s).
- Step E3/E4: NetworkManager removed the address and set it back by itself (carrier up -> `hostonly` auto-activated
  -> address back within 0.2 s). No `nmcli connection up hostonly` was needed. The cut of this run
  (about 82 to 83 s) was much longer than the 20 to 25 s of the plan and crossed four attempts.
- Step E4: the recommended cut of 20 to 25 s is the case of section 8b (restore inside attempt 1).
- The D33 watch did not end the client during the cable cycle (section 7).
- The row in the troubleshooting table about the client ending itself did not occur here.

## Files

| File | |
| :- | :- |
| `README.md` | this file |
| `timeline.py`, `timeline.txt` | the arithmetic of sections 3 to 6 and 9, and its output (17 checks, ruff clean) |
| `raw/` | the six files of section 2 |
| `checks/ping-pace-server-vm.txt` | the pace of `ping` on the server VM (section 6) |
