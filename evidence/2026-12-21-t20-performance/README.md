# T20: performance (R11, D24)

**Status: done on 2026-12-21. `runs/full40` is the full run: 12 of 12 checks PASS (2468 s, exit code 0).
Each of the checks R1 to R6 was shown to FAIL under a breakage of its own (`runs/break-*`, seven
breakages, each failed the check it targets); L1, C0, S1 and C1 to C3 have no breakage (see "Can the
checks fail?"). Every number below is copied from `runs/full40/summary.md` (made from
`runs/full40/runs.json` by `summarize.py`) or from the file that is named next to it.**

`runs/full`, the first full run, is kept as history and is superseded by `runs/full40`: its loss series
ran 10 s per run and ended before the inner connection retransmitted anything, so it led to a wrong
conclusion about TCP over TCP (see below); its check R3 accepted loss on one side only; and its
`summary.md` was made by an older `summarize.py` (no inner round trip, no per-qdisc columns). Nothing in
`runs/full` was changed.

**Namespace lab, one VM, 2 CPUs; client, server, LAN host and iperf3 share the same CPUs. These are lab
figures and not network figures.** Neither busvpn program reached 100 % of a core (61 to 84 % in the
tunnel runs, `runs/full40/summary.md`, section CPU time) and the whole VM used 1.44 to 1.58 of its 2
cores, so these data do **not** show that the CPU limits the throughput. What limits it was not measured.
The WAN is a veth link between `vl-client` and a router namespace; both busvpn programs run on the same
kernel. T23 repeats the main part between two machines.

```
.venv/bin/python -B evidence/2026-12-21-t20-performance/performance.py --label NAME   # 2468 s in the run below
.venv/bin/python -B evidence/2026-12-21-t20-performance/performance.py --quick        # about 85 seconds, no evidence
.venv/bin/python -B evidence/2026-12-21-t20-performance/summarize.py runs/NAME        # the tables again, from runs.json
.venv/bin/python -B evidence/2026-12-21-t20-performance/drops.py --label NAME         # the diagnostic, about 7 minutes
.venv/bin/python -B evidence/2026-12-21-t20-performance/phases.py runs/NAME           # loss runs second by second (no lab)
.venv/bin/python -B evidence/2026-12-21-t20-performance/selftest.py                   # the evidence code itself, about 2 minutes
```

It needs `sudo -n`, `iperf3`, `tshark` and `tcpdump`. It takes `lab/.lock` itself (do not put `flock`
around it), starts the lab cold (`down`, `up`, `check`) and removes it at the end, also after Ctrl+C
and SIGTERM. Exit code 0: every check passed, 1: a check failed, 2: the run broke and proved nothing.
The VM must be quiet: another test run or a compile on the same 2 CPUs spoils the numbers, and
check R6 says so.

## What is measured

| Point | Command (in the client's namespace) | Repetitions | Reported |
| :- | :- | :- | :- |
| Throughput | `iperf3 -c HOST -t 10 -J`, and with `-R` | 5 per path and direction | Mbit/s received by iperf3: median, smallest, largest, every run; retransmits of the sender |
| CPU | `utime + stime` of both busvpn processes from `/proc/<pid>/stat`, read just before and just after each throughput run | the same runs | percent of one core for the client and the server, the whole VM in cores, and "Mbit/s per core, extrapolated" (see below: not a measured capacity) |
| Reference | `openssl speed -evp aes-256-gcm -seconds 3` on the idle VM, outside the lab, before the series; 6 block sizes, 3 s each | 1 | kilobytes per second of one core by block size (`raw/openssl-speed.txt`). Not a measurement of the VPN and not a check: it is set next to the CPU of the Python loop, to see how large a part of the programs' time the cipher alone would be |
| Latency | `ping -D -c 100 -i 0.2` (no `-q`, so that every reply is kept) | 5 per path | avg and mdev of each run (ping's own summary), median over the runs, pooled median and 99th percentile |
| Latency under load | the same ping, 40 packets, started when the iperf3 server reports its first second, during a 12 s iperf3 run of the same path | 5 per path | the same, and answered of sent |
| Set-up time | the client from the start of its command (`sudo`, `ip netns exec`, Python) to the log line "connected to"; once without and once with `tcpdump` on `eth0` | 10 each | milliseconds; with the capture split in start to SYN, SYN to ServerHello, to the client's answer, to WELCOME, and WELCOME to the line |
| Packet loss | `iperf3 -c HOST -t 40 -J` (the client sends) with 10 ms delay and 0, 0.5, 1 and 2 % loss in each direction | 5 per point and path | Mbit/s, retransmits of the inner connection and of the VPN's connection to port 8443, the share that each netem qdisc dropped, and from iperf3's own connection: mean and largest round trip, seconds without data, time at which the receiver had the last byte |

The throughput series runs 10 s per run, the loss series 40 s (`Plan.loss_seconds`): 10 s ended before the
inner connection's first retransmit (see "What the numbers show about TCP over TCP"). Single stream,
default buffers, no `--omit` (the slow start is part of the run), a new `iperf3 -s -1` for every run, runs
of the two paths interleaved so that a drift of the VM hits both. Every run waits until the whole VM has
been at most 5 % busy for half a second (a condition, not a sleep).

### The two paths

| | tunnel | baseline |
| :- | :- | :- |
| Route | client, `tun0`, busvpn client, TLS 1.3 over the WAN, busvpn server, `tun0`, firewall of `server-net.sh`, `lan0`, LAN host | client, WAN, the server's WAN address |
| Target | `10.10.20.2`, iperf3 in `vl-lan` | `203.0.113.2`, iperf3 in `vl-server` |

TCP to `10.10.10.1` is blocked by the server's firewall, so the tunnel is measured to the LAN host. What
still differs between the two paths, and so is part of every ratio:

1. The baseline has no user-space program. The kernel moves the packets between veth devices, and TCP
   there builds aggregates of up to 64 KB (GSO), so the baseline runs at tens of Gbit/s: that is the
   speed of the lab's kernel, not of a network. In the tunnel every packet is read from `tun0` by one
   Python thread, framed, encrypted with AES-256-GCM, written to a TCP socket, and the same in reverse.
2. MTU 1400 inside the tunnel against 1500 outside (MSS 1348 against 1448), and `tun0` has no offload.
3. The tunnel path has two more hops in each direction: the server forwards from `tun0` to `lan0` (its
   firewall and connection tracking for tunnel traffic), and the LAN host is a namespace of its own.
4. TCP runs inside TCP: iperf3's connection inside the VPN's connection to port 8443.
5. In the tunnel runs four busy processes (iperf3 client and server, busvpn client and server) share
   the 2 CPUs, in the baseline runs two.

## Checks

One line per check in `verdicts.txt`. Every number that makes a run trustworthy is read from counters of
the kernel, because nothing is captured while iperf3 runs.

| Check | What it says | Where the evidence is |
| :- | :- | :- |
| L1 | the lab starts cold and `netns-lab.sh check` says that the LAN is private | `verdicts.txt` |
| C0 | before the client starts, iperf3 to the LAN host fails, and the reason is a timeout (the router drops the packets; a refusal or "unreachable" would be another cause) | `raw/control-no-tunnel.json` |
| R1 | every tunnel run went through the tunnel: the counters of `tun0` grew by at least the bytes that iperf3 delivered, in the direction of the data, and so did the kernel's counters (`ss -tin`: `bytes_acked`, `bytes_received`) of the one TCP connection to port 8443 | `runs.json` (`tun`, `outer`) |
| R2 | every baseline run stayed out of the tunnel: the counters of `tun0` did not move at all, the connection to port 8443 carried at most 4 KiB (keepalives), and `eth0` carried the payload | `runs.json` |
| R3 | the loss took effect, **for each of the two netem qdiscs separately** (`c0` towards the client, `s0` towards the server): at 0 % neither dropped anything; above 0 % each dropped a number of packets within 50 % of the setting, or within 4 standard deviations of the binomial count if that is wider; none dropped nothing. Loss on one side only fails | `runs.json` (`netem`) |
| R4 | no run failed silently: an iperf3 error (or no JSON, or no bytes) is a FAIL with its reason, the run is kept and **left out** of the numbers, never counted as 0. The **idle ping** must be answered in full. The **loaded ping** (next to iperf3) fails only if the tool failed: nothing sent, no reply at all, or no summary line; a request lost there is a result and is shown as "answered of sent" | `runs.json` (`error`, `sent`, `received`), `raw/*.json` |
| R5 | the CPU time that is read belongs to the programs: at least 20 % of a core for both in a tunnel run, at most 5 % in a baseline run | `runs.json` |
| R6 | the VM was at most 5 % busy when each run started | `runs.json` (`quiet`) |
| S1 | every start of the client reached "connected" (20 starts), and the capture holds SYN, ServerHello, the client's answer and a server record of 37 bytes (the WELCOME frame) for each of the 10 starts that had a capture (the other 10 starts ran without one) | `raw/setup-NN-frames.txt` |
| C1 to C3 | nothing is left behind: the PKI, the namespaces, and the real system (`ip -br link`, `ip route`, `ip_forward`, `tcp_no_metrics_save`) unchanged | `verdicts.txt` |

## Choices that matter for the numbers

- **CPU.** `/proc/<pid>/stat` counts what the kernel books to the process. The network work of the
  kernel (softirq) is booked to whichever process is running, so it is partly missing; the VM column
  (`/proc/stat`, all CPUs) is the upper bound. "Mbit/s per core, extrapolated" divides the throughput by
  the share of a core that the busier program used. It is an extrapolation to a program at 100 % of a
  core, which did not happen (61 to 84 %), and it assumes that CPU time grows in proportion to the
  bytes. It is **not** a measured capacity and says nothing about what limits the speed.
- **Loss.** `tc qdisc replace dev c0 root netem delay 10ms loss X% limit 100000` and the same on `s0`,
  both in the router (`vl-wan`). Each packet crosses one of the two on its way (`s0` towards the
  server, `c0` towards the client), so each direction gets 10 ms and X % once, a round trip is 20 ms
  plus the lab's own. The `limit` is raised because 1000 packets would drop at the speed of the
  baseline. With offloading on, TCP builds packets of up to 64 KB and netem drops (and counts) such
  an aggregate as one packet, so the loss per MTU-sized packet is far below the setting. The loss series
  therefore sets `gso_max_segs 1` on `eth0` of the client and of the server (`raw/offload-off.txt`).
  The control (G1, baseline at 1 % with the offloading left on, `raw/offload-on.txt`) shows the
  difference.
- **The R3 band.** Each qdisc is judged alone, within 50 % of the setting or within 4 standard deviations
  of the count, whichever is wider. The wider term matters when few packets are expected to be dropped
  (fewer than 64: then 4 standard deviations are more than 50 %): that is the case in `--quick`, which
  runs 3 s, and for the qdisc that carries only the acknowledgements. In `runs/full40` 20 of the 60
  readings (30 lossy runs, 2 qdiscs) had fewer than 64 expected drops, all of them `c0`; none of the 60
  would have failed a fixed band of 50 %, and the largest deviation used 65 % of the band
  (`runs/full40/r3-band.txt`, made by `phases.py --band` from `runs.json`). So the verdict of the full run
  does not depend on the wider term; `--quick` needs it, or it would fail on noise.
- **R4 for the loaded ping.** The tail drop at `tun0` while iperf3 fills the tunnel is the intended
  backpressure (`link.py`), and it can take a ping request with it. So a request lost next to iperf3 is
  a result (answered of sent in the latency table), not a failed run. The check fails only if the tool
  failed. The idle ping, on a quiet tunnel, must be answered in full. In `runs/full40` no ping was lost
  (200 of 200 next to iperf3 on each path), so the rule for a lost loaded ping is tested on made-up
  numbers only (`selftest.py`, R4 cases), not on a real loss.
- **Independent runs.** `net.ipv4.tcp_no_metrics_save=1` in the three namespaces (otherwise Linux gives
  the next connection to the same address the slow start threshold of the last, lossy one), and the
  client starts anew before every tunnel run of the loss series, so that no run inherits the window of
  the VPN's TCP connection from the one before. The sysctl is set in the namespaces only; C3 checks
  the real one.
- **Runs that fail.** The summary uses only runs without an error. A FAIL in R4 therefore shows as a
  smaller n in the tables and a FAIL line, and never as a value of 0.

## What was run on

| | |
| :- | :- |
| Command | `.venv/bin/python -B evidence/2026-12-21-t20-performance/performance.py --label full40` |
| Commit | `30239f3`, tree clean, script committed. The runs after it (breakages, `drops40`, selftest, T19 captures) ran on `4b2c572`; only a file under `docs/` differs between the two |
| Date | 2026-12-21, from 13:19:02 (+01:00), 2468 s |
| Tools | kernel 6.12.122+deb13-amd64, Python 3.13.5, OpenSSL 3.5.10 (library of Python and `openssl` CLI), iperf3 3.18, ping from iputils 20240905, TShark 4.4.19, tcpdump 4.99.5 |
| Host | VirtualBox VM with 2 CPUs (AMD Ryzen 7 7730U), 4016004 kB memory, load average 0.30 at the start, `tcp_congestion_control` cubic |
| Quiet VM (R6) | at most 3.0 % busy before each of the 85 runs; nothing else ran on the VM (no tests, no other lab user) |
| Plan | 5 runs per point, iperf3 10 s (throughput) and 40 s (loss), 100 pings, 40 pings under load, 10 client starts per kind |
| Files | `runs/full40/verdicts.txt` (the checks and one line per run), `summary.md`, `runs.json`, `phases.txt`, `raw/` (110 files: iperf3 JSON of every run, ping output, `setup-NN-frames.txt`, `openssl-speed.txt`, `offload-on.txt`, `offload-off.txt`, `control-no-tunnel.json`, `commands.txt` with the command of every file), `lab/` (logs of the busvpn programs), `captures/` (ten set-up captures, git-ignored) |

## Result

Verdicts (`runs/full40/verdicts.txt`): L1, C0, R1 to R6, S1 and C1 to C3 all PASS, exit code 0, nothing left
behind (`runs/exit-codes-t20b.txt`). The lines that carry numbers:

```
PASS  R1  every tunnel run went through the tunnel (40 runs and pings): tun0 counted 1.04 to 1.15 times the iperf3 payload and the TCP connection to port 8443 1.04 to 1.13 times it (never less; the rest is headers and TLS)
PASS  R2  every baseline run stayed out of the tunnel (45 runs and pings): the counters of tun0 grew by at most 0 packets and bytes, the connection to port 8443 carried at most 400 bytes (keepalives), and eth0 carried the payload
PASS  R3  the loss took effect (40 runs): the share of the packets that each netem qdisc dropped, in percent, towards the client (c0) and towards the server (s0), at the settings 0 %: 0.00 to 0.00 on c0 and 0.00 to 0.00 on s0; 0.5 %: 0.26 to 0.66 on c0 and 0.43 to 0.57 on s0; 1 %: 0.78 to 1.34 on c0 and 0.93 to 1.11 on s0; 2 %: 1.66 to 2.54 on c0 and 1.71 to 2.26 on s0; the qdiscs passed the payload (accepted: within 50% of the setting, or 4 standard deviations of the count)
PASS  R4  no run failed silently: all 95 iperf3 runs and pings gave a result (the idle ping was answered in full; the loaded ping got at least one answer, its lost share is a result)
PASS  R5  the CPU time belongs to the programs (20 runs): 61 to 84 % of a core in the tunnel runs, 0.0 to 0.1 % in the baseline runs
PASS  R6  the VM was quiet before every run (85 runs, at most 3.0% busy)
PASS  S1  every client start reached 'connected' (20 starts) and the capture shows the handshake of each of the 10 starts that had one
NOTE  G1  control, baseline at a setting of 1 % with the offloading of the devices left on (5 runs): netem dropped 0.30 to 0.61 % of the packets. ...
```

Every cell below is the median of 5 runs (10 starts for the set-up time), then the smallest and the
largest value in brackets. No run was removed. "Tunnel" is the path to the LAN host through the tunnel,
"baseline" the path to the server's WAN address without it; the differences between them are listed at
the top of this file.

### Throughput, iperf3 -t 10, Mbit/s (`summary.md`, section Throughput)

| Path | Direction | n | Mbit/s | Retransmits | All runs, sorted |
| :- | :- | :- | :- | :- | :- |
| baseline | fwd | 5 | 38839.1 (36059.2 to 40824.0) | 90 (0 to 373) | 36059 37454 38839 39853 40824 |
| tunnel | fwd | 5 | 563.5 (534.9 to 582.8) | 46 (32 to 77) | 535 545 564 570 583 |
| baseline | rev | 5 | 39381.6 (38983.4 to 41132.8) | 225 (0 to 787) | 38983 39191 39382 40551 41133 |
| tunnel | rev | 5 | 624.8 (607.7 to 632.8) | 53 (39 to 119) | 608 615 625 630 633 |

Tunnel / baseline: 0.015 forward and 0.016 backward (563.5 / 38839, 624.8 / 39382; `summary.md` prints
0.01 and 0.02). That is the speed of kernel TCP over veth devices (tens of Gbit/s, with 64 KB aggregates)
against a user-space program on the same 2 CPUs. It is a property of the lab and not a figure for a
network, where the link would set the limit. Per run, every value is in `raw/iperf3-throughput-*.json`.

**Session to session.** The same code on the same VM gave different medians in different sessions
(`runs/*/verdicts.txt`, throughput lines; n is 5 for `full` and `full40`, 3 for `drops` and `drops40`):

| Session | Commit | Tunnel fwd, Mbit/s | Tunnel rev, Mbit/s | Baseline fwd, Mbit/s |
| :- | :- | :- | :- | :- |
| `runs/full`, 11:36 | `8bfb889` | 538.9 (513.7 to 553.1) | 600.3 (588.3 to 610.0) | 32377 (31909 to 39851) |
| `runs/drops`, 12:04 | `a56ecec` | 581.1 (577.7 to 582.1) | 620.8 (618.1 to 645.4) | 38584 (38478 to 38711) |
| `runs/full40`, 13:19 | `30239f3` | 563.5 (534.9 to 582.8) | 624.8 (607.7 to 632.8) | 38839 (36059 to 40824) |
| `runs/drops40`, 14:11 | `4b2c572` | 574.1 (567.3 to 585.1) | 623.5 (620.1 to 635.8) | 39063 (37690 to 39958) |

The tunnel medians differ by up to 8 % forward (539 to 581) and 4 % backward (600 to 625); the baseline of
the first session was 16 to 17 % below the other three. The cause was not investigated. Inside a session
the fifth run of each throughput series was also slower than the first, by 4 to 12 % (`full40`: tunnel
forward 583, 570, 564, 535, 545 in the order of the runs; baseline forward 40824 to 36059), which is
consistent with a drift of the VM over the minutes of a series but does not show one. So one session gives a median and a
range, not a constant, and the figure for a slide is **about 0.55 to 0.6 Gbit/s through the tunnel in
this lab** (the medians of the four sessions are 0.54 to 0.58 Gbit/s forward and 0.60 to 0.62 backward),
not one number to the megabit.

Bytes on the way (tunnel runs, kernel counters): `tun0` carried 1.040 (1.039 to 1.040) bytes per payload
byte forward and 1.039 (1.039 to 1.041) backward (headers of the inner connection at MTU 1400) and the VPN's
connection to port 8443 carried 1.0036 (1.0036 to 1.0036) bytes per `tun0` byte (frame and TLS overhead).

### CPU time of the two busvpn programs (`summary.md`, section CPU time)

| Path | Direction | n | client % | server % | VM, cores | Mbit/s per core, extrapolated |
| :- | :- | :- | :- | :- | :- | :- |
| tunnel | fwd | 5 | 62 (61 to 62) | 83 (83 to 84) | 1.48 (1.44 to 1.49) | 680 (647 to 696) |
| baseline | fwd | 5 | 0 (0 to 0) | 0 (0 to 0) | 1.05 (1.01 to 1.07) | (the programs are idle) |
| tunnel | rev | 5 | 78 (78 to 78) | 74 (73 to 75) | 1.56 (1.53 to 1.58) | 803 (781 to 815) |
| baseline | rev | 5 | 0 (0 to 0) | 0 (0 to 0) | 1.06 (1.04 to 1.12) | (the programs are idle) |

The programs use 61 to 84 % of one core, neither reaches 100 %, and the whole VM is busy for 1.44 to 1.58
of its 2 cores in the tunnel runs, and 1.01 to 1.12 cores in the baseline runs (the two iperf3
processes and the kernel). So the data do not show a CPU limit: no program is saturated, and the VM has
0.4 to 0.6 of a core that was idle or that these figures do not account for. Why the programs stay below 100 % (waiting for
the socket or for `tun0`, work that the kernel books to other processes, or something else) was not
measured. The column "Mbit/s per core, extrapolated" is the throughput divided by the share of a core
that the busier program used; it is what the figure would be if the program could use a whole core at the
same cost per bit, which is an assumption and not a measured capacity. Process CPU time leaves out the
network work that the kernel books to other processes, so the VM column is the upper bound. Which part of
the programs' time is the TLS, which the Python loop and which the system calls was not profiled.

### Reference: how large is the cipher alone? (`raw/openssl-speed.txt`, `summary.md`)

| Block, bytes | 16 | 64 | 256 | 1024 | 8192 | 16384 |
| :- | :- | :- | :- | :- | :- | :- |
| Mbit/s | 359 | 1371 | 4989 | 14609 | 34967 | 38905 |

`openssl speed -evp aes-256-gcm -seconds 3`, one core of this VM, the cipher that the handshake negotiates.
It is not a measurement of the VPN. At the median tunnel throughput of 564 Mbit/s the encryption alone
(at the 1024-byte speed, 14609 Mbit/s) would take 3.9 % of one core, against 83 % of a core used by the
busier program. So the cipher is a small part of what the programs do (about 5 % of the busier program's
time); what the rest consists of, and whether it limits the speed, was not measured.

### Latency, ping -c 100 -i 0.2, milliseconds (`summary.md`, section Latency; `raw/ping-*.txt`)

| Series | Path | n | avg of a run | mdev of a run | Pooled median | Pooled 99 % | Answered of sent |
| :- | :- | :- | :- | :- | :- | :- | :- |
| idle | baseline | 5 | 0.061 (0.060 to 0.062) | 0.006 (0.005 to 0.011) | 0.062 | 0.080 | 500 of 500 |
| idle | tunnel | 5 | 0.832 (0.818 to 0.846) | 0.083 (0.076 to 0.088) | 0.844 | 1.010 | 500 of 500 |
| loaded | baseline | 5 | 0.021 (0.020 to 0.024) | 0.004 (0.001 to 0.011) | 0.021 | 0.046 | 200 of 200 (0.0 % lost) |
| loaded | tunnel | 5 | 6.559 (6.285 to 7.085) | 2.701 (2.518 to 2.812) | 6.625 | 12.200 | 200 of 200 (0.0 % lost) |

An idle round trip through the tunnel takes 0.832 ms against 0.061 ms to the server's own address, 0.77
ms more (difference of the medians of the averages). That is the difference between **the two paths** and
not the cost of the tunnel's encryption alone: the tunnel path also crosses one more link, the server's
forwarding and firewall in both directions, and the LAN host (item 3 above). How the 0.77 ms splits
between those and the busvpn programs was not measured. Next to an iperf3 run through the tunnel the
round trip is 6.559 ms on average (6.285 to 7.085), with a pooled 99th percentile of 12.2 ms; the ping
waits behind the packets of iperf3 in the same path. iperf3 itself ran at 550.5 (535.4 to 583.4) Mbit/s
through the tunnel and 39662.8 (38224.5 to 41482.0) on the baseline during these pings. All pings were
answered; `loaded baseline` is faster than `idle baseline` (0.021 against 0.061 ms), probably because the
CPUs are awake during iperf3 (not investigated).

### Set-up time of the client, milliseconds (`summary.md`, section Set-up time; `raw/setup-NN-frames.txt`)

| Kind | n | Start to 'connected' | Start to SYN | SYN to ServerHello | SYN to the client's answer | SYN to WELCOME | WELCOME to 'connected' | Start to 'connected', in the order of the runs |
| :- | :- | :- | :- | :- | :- | :- | :- | :- |
| plain | 10 | 106 (104 to 115) | - | - | - | - | - | 112 115 105 104 106 105 106 108 105 105 |
| capture | 10 | 107 (104 to 109) | 94.2 (91.6 to 96.4) | 1.9 (1.7 to 3.3) | 2.8 (2.5 to 4.1) | 3.6 (3.4 to 5.1) | 8.5 (7.4 to 9.7) | 109 104 107 106 106 105 108 109 108 105 |

106 ms (104 to 115) from the start of the command to the line "connected to". The handshake on the wire,
from the SYN to the server's WELCOME record, takes 3.6 ms (3.4 to 5.1) of it, TCP and the TLS 1.3 handshake
with mutual authentication and X25519MLKEM768 included; the lab's round trip is 0.06 ms, so on a real WAN
the round trips come on top, which this run does not measure. Before the SYN go 94.2 ms (91.6 to 96.4):
`sudo`, `ip netns exec`, Python with its imports, reading the certificates and creating the TLS context
(not split further). After WELCOME the client needs 8.5 ms (7.4 to 9.7) to open `tun0`, add the route
and log the line. A capture running next to the client does not change the total (107 ms, 104 to 109).

### Packet loss on the WAN, iperf3 -t 40, the client sends (`summary.md`, section Packet loss)

netem on the router, `delay 10ms loss X%` in each direction (device `c0` towards the client, `s0` towards
the server, each packet crosses one), so the round trip is 20 ms plus the lab's own; `gso_max_segs 1` on
both ends. "Dropped" is what each qdisc counted (R3).

| Loss | Path | n | Mbit/s | Share of the same path at 0 % | Inner retransmits | Outer retransmits | Dropped % c0 | Dropped % s0 |
| :- | :- | :- | :- | :- | :- | :- | :- | :- |
| 0 % | baseline | 5 | 751.2 (556.6 to 789.9) | 100 % | 38 (8 to 233) | - | 0.00 (0.00 to 0.00) | 0.00 (0.00 to 0.00) |
| 0 % | tunnel | 5 | 275.9 (242.9 to 302.2) | 100 % | 461 (435 to 2104) | 4 (0 to 8) | 0.00 (0.00 to 0.00) | 0.00 (0.00 to 0.00) |
| 0 % | tunnel / baseline |  | 0.37, ranges apart |  |  |  |  |  |
| 0.5 % | baseline | 5 | 8.4 (8.1 to 9.3) | 1 % | 158 (147 to 164) | - | 0.55 (0.45 to 0.66) | 0.53 (0.49 to 0.57) |
| 0.5 % | tunnel | 5 | 8.3 (8.0 to 9.8) | 3 % | 306 (258 to 957) | 164 (161 to 183) | 0.47 (0.26 to 0.59) | 0.54 (0.43 to 0.56) |
| 0.5 % | tunnel / baseline |  | 0.99, ranges overlap |  |  |  |  |  |
| 1 % | baseline | 5 | 5.9 (5.6 to 6.2) | 1 % | 207 (201 to 213) | - | 1.01 (0.82 to 1.03) | 1.02 (0.94 to 1.07) |
| 1 % | tunnel | 5 | 5.5 (5.5 to 6.1) | 2 % | 353 (266 to 434) | 227 (217 to 241) | 1.02 (0.78 to 1.34) | 1.04 (0.93 to 1.11) |
| 1 % | tunnel / baseline |  | 0.94, ranges overlap |  |  |  |  |  |
| 2 % | baseline | 5 | 3.8 (3.7 to 4.0) | 1 % | 265 (242 to 276) | - | 1.84 (1.66 to 2.28) | 1.96 (1.71 to 2.08) |
| 2 % | tunnel | 5 | 3.6 (3.3 to 3.9) | 1 % | 366 (322 to 385) | 305 (289 to 316) | 1.91 (1.66 to 2.54) | 2.02 (1.87 to 2.26) |
| 2 % | tunnel / baseline |  | 0.94, ranges overlap |  |  |  |  |  |

"Ranges overlap" means that the smallest and largest values of the two sets of runs overlap: the medians
are then not shown to differ, and a ratio above or below 1 does not mean that one path is faster. The
first full run printed ratios of 1.16, 0.96 and 1.17 for its 10 s runs; their ranges overlapped too, so
they never meant that the tunnel was faster.

What iperf3's own connection saw in the same runs (`summary.md`, "What iperf3's own connection saw in the
loss runs"; from `raw/iperf3-loss-*.json`: the sender's `mean_rtt`, `max_rtt`, the intervals of one second
that carried 0 bytes, and the end time of the receiver):

| Loss | Path | n | Mean round trip, ms | Largest round trip, ms | Seconds without data (of 40) | Receiver done at, s |
| :- | :- | :- | :- | :- | :- | :- |
| 0 % | baseline | 5 | 22 (21 to 23) | 35 (30 to 57) | 0 (0 to 0) | 40.0 (40.0 to 40.0) |
| 0 % | tunnel | 5 | 25 (24 to 25) | 31 (28 to 35) | 0 (0 to 0) | 40.0 (40.0 to 40.0) |
| 0.5 % | baseline | 5 | 22 (22 to 23) | 30 (27 to 42) | 0 (0 to 0) | 40.0 (40.0 to 40.0) |
| 0.5 % | tunnel | 5 | 855 (749 to 1580) | 1472 (1306 to 3593) | 11 (8 to 16) | 41.0 (40.8 to 41.5) |
| 1 % | baseline | 5 | 22 (22 to 23) | 32 (31 to 41) | 0 (0 to 0) | 40.0 (40.0 to 40.0) |
| 1 % | tunnel | 5 | 1072 (997 to 1253) | 1980 (1742 to 2385) | 16 (14 to 18) | 41.4 (41.0 to 41.4) |
| 2 % | baseline | 5 | 24 (23 to 26) | 36 (32 to 71) | 0 (0 to 0) | 40.0 (40.0 to 40.0) |
| 2 % | tunnel | 5 | 1372 (1315 to 1720) | 2657 (2295 to 3084) | 21 (19 to 23) | 41.7 (41.4 to 42.6) |

Control G1, offloading of the devices left on, baseline at a setting of 1 %, 5 runs: 9.0 (7.4 to 16.3)
Mbit/s, and netem dropped 0.54 (0.30 to 0.61) % of the packets, against 5.9 Mbit/s and about 1.0 % with
`gso_max_segs 1`: a 64 KB aggregate counts as one packet in netem, so without the setting the series would
have measured far less loss than it says (`raw/offload-on.txt`, `iperf3-loss-gso-on-*.json`).

### What the numbers show about TCP over TCP

An earlier version of this section said that the inner connection never saw a loss and that no collapse
occurred. That was wrong. It rested on the 10 s runs of `runs/full`, which ended before the inner
connection's first retransmit (see item 3), and it did not look at the round trip of iperf3's own
connection. What the 40 s runs show:

1. **Average throughput: the same as one TCP connection under the same loss.** At 0.5, 1 and 2 % the
   tunnel gave 8.3 (8.0 to 9.8), 5.5 (5.5 to 6.1) and 3.6 (3.3 to 3.9) Mbit/s, and the baseline 8.4 (8.1
   to 9.3), 5.9 (5.6 to 6.2) and 3.8 (3.7 to 4.0) (`runs/full40/summary.md`, section Packet loss). The
   ratios are 0.99, 0.94 and 0.94 and the ranges overlap at every point, so the tunnel is not shown to be
   slower or faster. Both fall to 1 to 3 % of their own 0 % value. The collapse of the average
   throughput that is feared from TCP inside TCP did not appear.
2. **Inside the tunnel the connection behaves differently from the baseline's, in time.** From iperf3's
   own connection (table above, `raw/iperf3-loss-tunnel-fwd-loss*.json`): the mean round trip was 855,
   1072 and 1372 ms at 0.5, 1 and 2 % (baseline 22 to 24 ms), the largest 1472, 1980 and 2657 ms (up to
   3593 ms in one run), and 11, 16 and 21 of the 40 seconds carried not one byte (baseline: 0 of 40). The
   receiver had the last byte 1.0 to 1.7 s after the end of the test (baseline: 0.0). The inner
   connection also retransmitted 306, 353 and 366 packets, against 158, 207 and 265 on the baseline. So
   the same average comes with stalls of seconds and a round trip that is 39 to 57 times that of the baseline:
   data waits behind something for up to seconds. This is what the review of the evidence found with 40 s
   runs of its own (337 to 416 inner retransmits, 0.9 to 1.3 s mean round trip, 13 to 21 s without data,
   n = 1 each; not kept in this directory).
3. **10 s against 40 s.** The inner connection does not retransmit before the second 13 to 22 of the run,
   so a run of 10 s sees only the start (`runs/full40/phases.txt`, made by `phases.py` from the same JSON):

   | Loss | tunnel, 10 s runs (`runs/full`): Mbit/s; inner retransmits; mean round trip, ms; seconds without data | tunnel, 40 s runs (`runs/full40`): the same | First inner retransmit in the 40 s runs, second |
   | :- | :- | :- | :- |
   | 0.5 % | 9.6; 0; 822 (411 to 1157); 2 (0 to 3) | 8.3; 306 (258 to 957); 855 (749 to 1580); 11 (8 to 16) | 15 (14 to 22) |
   | 1 % | 6.4; 0; 302 (279 to 627); 0 (0 to 1) | 5.5; 353 (266 to 434); 1072 (997 to 1253); 16 (14 to 18) | 15 (13 to 16) |
   | 2 % | 4.3; 0; 491 (405 to 873); 0 (0 to 2) | 3.6; 366 (322 to 385); 1372 (1315 to 1720); 21 (19 to 23) | 15 (15 to 16) |

   The tunnel's throughput is 14 to 16 % lower in the 40 s runs than in the 10 s runs (the ranges
   overlap; the baseline gave 8.3, 6.7 and 3.7 Mbit/s in 10 s and 8.4, 5.9 and 3.8 in 40 s). The round trip
   was already 0.3 to 0.8 s in the 10 s runs and 0.4 to 0.5 s in the first 10 s of the 40 s runs, and it
   grows to 0.9 to 1.7 s in seconds 10 to 40 (`phases.txt`). The inner retransmits, the seconds without
   data and the largest round trips only appear later. The 10 s figures are not wrong, they end too early
   to show it. The 40 s runs are the ones to quote.
4. **Where the data waits, as far as a counter shows it** (`drops.py --label drops40`; `runs/drops40/`,
   4 runs of 40 s sampled once a second at the client; the table is `runs/drops40/sampler.txt`, made by
   `phases.py --sampler`, from `raw/sampler-loss*.tsv` and the iperf3 JSON of the same run):

   | Run | Send queue of the connection to 8443, median / largest, kB | Samples at 95 % or more of the largest | `tx_dropped` of `tun0` | Inner retransmits | Mean inner round trip, ms | Seconds without data |
   | :- | :- | :- | :- | :- | :- | :- |
   | 0.5 %, #1 | 225 / 226 (0.2 s at 7.6 Mbit/s) | 33 of 41 | 308 | 306 | 729 | 10 of 40 |
   | 1 %, #1 | 120 / 126 (0.2 s at 5.7 Mbit/s) | 22 of 41 | 320 | 317 | 887 | 16 of 40 |
   | 1 %, #2 | 523 / 528 (0.8 s at 5.4 Mbit/s) | 36 of 44 | 520 | 399 | 1433 | 19 of 40 |
   | 2 %, #1 | 80 / 91 (0.2 s at 3.7 Mbit/s) | 9 of 42 | 380 | 380 | 1260 | 20 of 40 |

   - **The VPN's own connection at the client holds 80 to 523 kB** (median), which is 0.2 s of the run's
     data in three runs and 0.8 s in one. In three of the four runs it sat at 95 % or more of its largest value in more than half
     of the samples (33 of 41, 22 of 41, 36 of 44), which looks like a full send buffer for most of the
     run (the size of the buffer itself was not read). In the 2 % run it did not (9 of 42).
   - **The queue of `tun0`'s qdisc was empty** in every sample (0 packets, 0 drops). The loss is not
     there. But `tx_dropped` of the device grew by about as many packets as the inner connection
     retransmitted (308 against 306, 320 against 317, 380 against 380; 520 against 399 in the fourth
     run). So the packets that the inner connection sends again are those that the tun device dropped
     (the tun driver drops when its own queue is full; that queue was not read), not packets that the
     WAN lost: the WAN's losses are repaired by the outer connection (164 to 305 outer retransmits per
     run in the loss table). Without loss the two numbers are equal in every run: 9 of 9 in
     `runs/drops40/verdicts.txt` (the six 10 s runs, and 1953, 285 and 724 at 0 % loss, 40 s).
   - **What this does not explain.** The send queue at the client accounts for 0.2 s of a mean inner
     round trip of 0.73 to 1.26 s in three runs and 0.8 s of 1.43 s in the fourth. The rest was **not
     measured**. The place where the standard account of TCP over TCP puts it, the receiving side of the
     outer connection (everything behind a lost segment waits for its retransmission, and the
     acknowledgements come back the same way: head-of-line blocking), was not sampled; neither were the
     queues of the server. Nor was it measured whether the client program was blocked on a full socket
     when `tun0` dropped (the chain "full send buffer, program stops reading `tun0`, device queue
     overflows" fits the three counters above but is not proven by them).
5. **At 0 % loss the inner connection also sees drops, from the tunnel itself.** Through the tunnel the
   iperf3 connection retransmitted 32 to 119 packets per 10 s run in the throughput series and 435 to
   2104 per 40 s run at 0 % loss with 20 ms of delay, with the VPN's connection at 0 to 8 retransmits.
   `drops.py` found in each of the 9 tunnel runs without loss (`runs/drops40/verdicts.txt`) that the retransmits equal
   the increase of `tx_dropped` of `tun0` on the sending side (client for the client sending, server for
   `-R`) and that no other drop counter that it reads grew. It is a tail drop at the device, which the
   inner connection treats as congestion, as it would on any link. This is probably part of why the
   tunnel reaches only 276 (243 to 302) Mbit/s at 20 ms against 751 (557 to 790) for the baseline in
   the same series; that was not tested separately.
6. **What this does not show.** Only the client sending, 40 s runs, 10 ms each way, uniform random loss,
   one stream, default buffers and queue lengths, one VM. Whether the average would diverge from the
   baseline's with a longer round trip, bursty loss, or the other direction was not tried.

### Diagnostic: where the inner retransmits come from (`drops.py`, `runs/drops40/`)

Not a check. `.venv/bin/python -B evidence/2026-12-21-t20-performance/drops.py --label drops40` (commit
`4b2c572`, 7 minutes, exit code 0). Question 1 repeats 3 runs per point with the code of `performance.py` and
reads the drop counters of every device in the three nodes, the qdisc drops and some TCP counters
(`nstat`) before and after each run. Question 2 is the sampler of item 4 above. Everything that grew is
in `runs/drops40/verdicts.txt` and `runs/drops40/drops.json`:

| Run | Inner retransmits | What grew |
| :- | :- | :- |
| tunnel, client sends, 10 s, 3 runs | 227, 179, 111 | `tx_dropped` of client `tun0`: +227, +179, +111 |
| tunnel, `-R`, 10 s, 3 runs | 78, 81, 90 | `tx_dropped` of server `tun0`: +78, +81, +90 |
| tunnel, 40 s, 20 ms, 0 % loss, 3 runs | 1953, 285, 724 | `tx_dropped` of client `tun0`: +1953, +285, +724 |
| baseline, 6 runs | 0, 315, 691, 0, 0, 0 | nothing that is read |

The retransmits of the baseline (also at 0 % loss in the loss series: 8 to 233 per 40 s run) are **not
explained** by this: no counter that the diagnostic reads grew. The first diagnostic run
(`runs/drops`, commit `a56ecec`, 10 s lossy runs, no sampler) is kept as history; it gave the same
equality for 9 runs.

### Outliers, not removed

- **Throughput, the fifth run is slower than the first** in all four series (baseline forward 40824 to
  36059, backward 41133 to 38983; tunnel forward 583 to 545, backward 633 to 608); in two of them every
  run is slower than the one before. Kernel TCP over veth at this speed is not stable, and only the median
  is meant to be quoted. Cause not investigated.
- **Baseline, 0 % loss, 40 s, run 5:** 556.6 Mbit/s and 233 retransmits against 696 to 790 and 8 to 45 in
  the other four. Not explained; no counter of the baseline's drops was read in that series.
- **Tunnel, 0 % loss:** inner retransmits 435, 458, 461, 1178 and 2104 (bursts of drops at `tun0`, see
  item 5); throughput 243 to 302 Mbit/s.
- **Tunnel, 0.5 % loss, run 3:** 957 inner retransmits, a mean inner round trip of 1580 ms and 16 s
  without data, against 258 to 328, 749 to 907 ms and 8 to 12 s in the other four; its throughput (8.6
  Mbit/s) was not affected. Not explained; one run of five.
- **Idle ping, baseline, run 4:** mdev 0.011 ms, the largest of the five (median 0.006, range 0.005 to
  0.011); no reply was lost. Cause unknown, one run.
- **The control G1** has the widest spread (7.4 to 16.3 Mbit/s): it is a control and not a result.

## Can the checks fail?

Seven breakages, each damages one thing and one check must turn FAIL. `--quick --break NAME --out
runs/break-NAME` (short mode, so the numbers in them are no evidence). Every one ended with exit code 1 and an
empty `ip netns list` (`runs/exit-codes-t20b.txt`); the output is `runs/break-NAME/verdicts.txt`. They ran
on `4b2c572`, on the code that also made `full40`, and replaced the five directories of the first
run (`a56ecec`; they are in git).

| `--break` | What is damaged | Result |
| :- | :- | :- |
| `tunnel-bypass` | the "tunnel" runs go to the server's WAN address | **R1 FAIL**, 8 of 8 failed: "tun0 tx grew by 0 bytes, iperf3 moved 14166523904; port 8443 carried 25 bytes". **R5 FAIL**, 2 of 4: "a busvpn program was below 20 % of a core while the tunnel ran at full speed: client 0.0 %, server 0.0 %" |
| `baseline-through-tunnel` | the "baseline" runs go to the LAN host | **R2 FAIL**, 9 of 9 failed (tun0 counted 243136615 bytes sent and the connection to port 8443 carried 246353013 bytes). **R5 FAIL**, 2 of 4: "above 5 % of a core during the baseline: client 62.0 %, server 87.4 %" |
| `loss-not-applied` | netem is set up without the loss, but the script claims it | **R3 FAIL**, 6 of 8 failed: "c0 dropped nothing of 5020 packets at a setting of 0.5 %; s0 dropped nothing of 61070 packets" |
| `loss-one-side` | netem drops packets towards the client only, none towards the server | **R3 FAIL**, 6 of 8 failed: "s0 dropped nothing of 26542 packets at a setting of 0.5 %". The rule of the first run (the sum of both qdiscs within a factor of 3) accepted this (0.50 % of all packets at a setting of 1 %; `runs/selftest.txt`, "R3 control") |
| `iperf-error` | the first tunnel run asks for a port where nobody listens | **R4 FAIL**, 1 of 19: "iperf3 says: unable to connect to server ... Connection refused". The run is in `raw/` and in `runs.json` with its error; the summary has n = 0 for that cell (`-`), not a value of 0 |
| `cpu-wrong-pid` | the CPU is read from the `sudo` around each program | **R5 FAIL**, 2 of 4: "below 20 % of a core while the tunnel ran at full speed: client 0.0 %, server 0.0 %" |
| `busy-vm` | a program that burns one CPU of the VM runs during the throughput series | **R6 FAIL**, 4 of 17: "the VM was 50% busy at the start" (also 49, 38 and 39 %) |

In every breakage the other checks stay PASS, except where the damage reaches them by itself (R5 beside R1
and R2: when the traffic goes the wrong way the CPU numbers are wrong too).

**Checks without a breakage:** L1, C0, S1 and C1 to C3 were not shown to fail in this directory (G1 is a
note and not a check). R4 has one breakage for the iperf3 error and, for the loaded ping, only the
judgement function with made-up numbers. Where a check is a function of its numbers (R3, R4) `selftest.py`
tests the function directly, in both directions, with a control that runs the old rule
(`runs/selftest.txt`, 19 R3 and R4 cases).

**The evidence code itself.** `selftest.py` (`runs/selftest.txt`, exit code 0, all cases PASS) shows two
properties of the scripts (`performance.py`, `drops.py`, and `captures.py` of T19) and of the lab
fixture of the integration tests, each with a control that runs the code of commit `66e82ba`, which had the
defect, and must show it:

- *A run that does not get the lock leaves the other run's lab alone.* A stand-in run holds `lab/.lock`
  with a lab and a process in it; each script, with the wait shortened to 3 s, exits with 2 (the pytest
  fixture with 1), says that it gave up waiting, does not judge C2, and the other lab (4 namespaces and its
  process) is still there. The old code removed that lab in all three cases (0 namespaces, the process gone).
- *A second signal during the cleanup leaves nothing behind.* Two SIGTERM (0.25 s apart, and the second
  one in the cleanup, 0.15 s after the line "ERROR  the run broke") with `TMPDIR` in a scratch directory:
  each script exits with 2 and leaves no directory, no namespace and (for `captures.py`, which had one
  key log at that moment) no key log. The old `performance.py` and `captures.py` were killed by the second
  signal (exit code -15) and left their temporary directory.

## Files

| Path | Content |
| :- | :- |
| `performance.py` | the script: lab, runs, checks |
| `summarize.py` | the tables from `runs.json`, no lab needed |
| `drops.py` | the diagnostic of the inner retransmits and of the places where data waits (no checks) |
| `phases.py` | the loss runs second by second, and the sampler table, from raw files, no lab needed |
| `selftest.py` | the tests of the evidence code (R3 and R4 judgement, the lock, a second signal) |
| `runs/full40/` | the full run on which this README rests; besides the files of every run `phases.txt` (the loss runs second by second) and `r3-band.txt` (made by `phases.py`) |
| `runs/full/` | the first full run, 10 s loss series, kept as history (superseded) |
| `runs/break-NAME/` | the seven breakages, short mode |
| `runs/drops40/` | the diagnostic with the sampler: `verdicts.txt`, `drops.json`, `sampler.txt`, `raw/sampler-loss*.tsv` |
| `runs/drops/` | the first diagnostic, kept as history |
| `runs/selftest.txt` | the output of `selftest.py` |
| `runs/exit-codes-t20b.txt` | exit codes and namespace lists after the runs of this version; `runs/exit-codes.txt` those of the first |
| `runs/<label>/verdicts.txt` | the checks and one line per run, as printed |
| `runs/<label>/summary.md` | the tables |
| `runs/<label>/runs.json` | everything that was measured: counters, CPU, round trips, checks per run |
| `runs/<label>/raw/` | iperf3's JSON of every run, ping's output, the packets of every set-up capture as text, `openssl-speed.txt`, `commands.txt` (which command made which file) |
| `runs/<label>/lab/` | the logs of the busvpn programs |
| `runs/<label>/captures/` | the ten captures of the set-up series (git ignores `*.pcap`); they hold the handshake only, no key |

## Not covered

- **Two machines.** All of it is one kernel and veth links; T23 repeats the main part.
- **The receiving side of the outer connection** and the server's queues under loss: where the rest of the
  inner round trip (0.5 to 1 s of 0.7 to 1.4 s) is spent was not sampled. Whether the client program was
  blocked on a full socket was not read either.
- **What limits the throughput.** No program was saturated, and what the programs wait for was not
  measured; no profile was made (TLS against the Python loop and the system calls). Only the cipher alone
  was measured, as a reference.
- **A lost loaded ping.** None was lost in `full40`; the rule for it is tested on made-up numbers only.
- **Packet loss in the other direction** (`-R`), with several streams, with bursts or a longer round
  trip.
- **The cause of the baseline's own retransmits and of the drift inside a series.**
- **Setting `txqueuelen` or the socket buffers**: all defaults of the VM.
- **Latency and throughput of other MTUs, other ciphers or another congestion control.**
- **A comparison with another VPN** (WireGuard, OpenVPN): not part of this work.
- **Breakages for L1, C0, S1 and C1 to C3.**

## Safety of the run

The throwaway PKI is in a directory from `mkdtemp` (mode 0700) outside the repository and is deleted in a
`finally`. No key log is made and no capture runs during the throughput; the ten captures of the
set-up series are lab traffic of the handshake. The scripts clean up only after they hold the lock, and
they ignore SIGINT, SIGTERM and SIGHUP from the first signal on until the directory is gone
(`selftest.py` above). After SIGKILL nothing can clean up: the next run removes the namespaces in its cold
start and prints a WARNING that names the directory of the PKI.
