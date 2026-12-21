# D36: do shorter queues in front of the WAN shorten the round trip inside the tunnel under loss?

**Status: done on 2026-12-21. `runs/full` is the run: 19 of 19 checks PASS, exit code 0, 2780 s. Result: the
inner round trip falls clearly with a shorter tun queue (knob A) and falls by three quarters with A and a
not-sent limit (knob B) together, but every configuration with A loses throughput without loss, so no
configuration meets D36. The code stays unchanged.** Every number below is copied from
`runs/full/summary.md` (made from `runs/full/runs.json` by `d36.py --summarize`) or from the file that is
named next to it.

**Namespace lab, one VM, 2 CPUs; client, server, LAN host and iperf3 share the same CPUs. These are lab
figures and not network figures.** Two machines (T23) were not used.

## The one command

```
.venv/bin/python -B evidence/2026-12-21-d36-queues/d36.py --label full      # 2780 s (46 min 21 s), exit code 0
.venv/bin/python -B evidence/2026-12-21-d36-queues/d36.py --summarize evidence/2026-12-21-d36-queues/runs/full
.venv/bin/python -B evidence/2026-12-21-d36-queues/breakages.py --break NAME   # about 90 s each, exit code 1 is expected
.venv/bin/python -B evidence/2026-12-21-d36-queues/breakages.py --selftest     # no lab, about 1 s
```

It needs `sudo -n`, `iperf3`, `ss`, `patch`. It takes `lab/.lock` itself (do not put `flock` around it),
starts the lab cold (`down`, `up`, `check`), removes it at the end and deletes the throwaway PKI and the
patched copy of `src/`. It uses `performance.py` of T20 (`measure()`, `set_netem()`, `segmentation()`,
`control_without_tunnel()`, `make_pki()`, `take_lock()` and the loss judgement R3) as it is; `drops.parse_ss`
is copied into `d36.py` because it also had to read the send buffer (`tb`). Nothing in `src/`, `tests/`, `lab/`,
`deploy/` or the T20 directory was changed.

| | |
| :- | :- |
| Commit | `66b074a` (`runs/full/verdicts.txt`); the product directories (`src deploy lab scripts config tests/integration pyproject.toml`) were clean, this directory was not committed. HEAD moved to `6151d97` during the work; `git diff --stat 66b074a HEAD` over `src deploy/server-net.sh lab scripts tests config pyproject.toml` is empty |
| Script as run | `d36.py` sha256 `2598be30aff087727dc34a9d08cacd25c7912620e57696db8e94b30fd62cbdf8` (unchanged since the run), `patch.diff` sha256 `6ad3852affb29c8444695af3c078e50a45b5146d8ed88623321bceaccb86a43e` |
| Date | 2026-12-21, from 16:38:30 (+01:00) |
| Tools | kernel 6.12.122+deb13-amd64, Python 3.13.5, iperf3 3.18, iproute2 6.15.0 |
| Host | VirtualBox VM, 2 CPUs (AMD Ryzen 7 7730U), 4016004 kB, load average 0.34 at the start, `tcp_congestion_control` cubic |
| Quiet VM (R6) | at most 3.0 % busy before each of the 87 runs; documents were also being written on the VM meanwhile (as reported, not measured) |
| Plan | 6 configurations; no netem 10 s x 5; 1 % loss 40 s x 5 (+ 3 baseline runs); a sampled round at 1 %, 40 s x 1; 0 % loss 40 s x 3; 10 ms each way in the netem series |

## What was done

**Knob A, the length of the queue of `tun0`.** `ip link set dev tun0 txqueuelen N` in `vl-client`, after the
client is connected. The server's `tun0` is left at its default: only the client sends, and a short queue on
the server would drop its acknowledgements (see "Not measured"). The default is 500 (`qlen 500` in
`raw/*/proof-*.txt`, `TUN_READQ_SIZE` in the kernel).

**Knob B, `TCP_NOTSENT_LOWAT` on the outer socket.** `patch.diff` adds one `setsockopt` to `Link.__init__`
(`src/busvpn/link.py`, next to `TCP_NODELAY`; client and server both create their `Link` there), on when the
variable `BUSVPN_D36_NOTSENT_LOWAT` is set:

```
+        # D36 experiment, not product code: limit the data that is written and not yet sent.
+        lowat = os.environ.get("BUSVPN_D36_NOTSENT_LOWAT")
+        if lowat:
+            sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NOTSENT_LOWAT, int(lowat))
```

(plus `import os`). The run applies it to a copy of `src/` in the throwaway directory and starts the
programs with `PYTHONPATH` set to that copy. The sysctl `net.ipv4.tcp_notsent_lowat` is not used, because it
would also hit iperf3's own sockets. Only `src/` was copied (not `tests scripts lab config deploy
pyproject.toml`): the harness, the lab script and the firewall script have to be the real ones, because
`sudo` and the lock belong to the real paths, and only the programs under test are changed. K3a and K3b
below show that the copy differs from `src/` in the lines of the patch and nothing else, and that the
programs import it.

**Configurations** (`CONFIGS` in `d36.py`):

| Name | Knob A (txqueuelen of the client's `tun0`) | Knob B (lowat) | Role |
| :- | :- | :- | :- |
| 0 | 500 (default) | not set | the control, same session |
| A64 | 64 | not set | candidate A |
| B32k | 500 | 32768 | candidate B |
| A64+B32k | 64 | 32768 | A and B together |
| A256+B32k | 256 | 32768 | the one more point (the rule: if A+B helps, vary A once) |
| L5000 | 5000 | not set | negative control: a deliberately long queue, must not be better |

**Order.** The configurations are interleaved round robin in every series, with a rotating start (round 1:
0, A64, ...; round 2 starts with A64, ...). Every run starts a **fresh server and a fresh client**, because the
variable of knob B is read when a connection is made, and stops both after the run. The series: no netem 10 s
(the throughput series of T20, with the offloading of the devices on, as there); then `gso_max_segs 1` on both
ends and netem `delay 10ms loss 1%` in each direction, 40 s, 5 rounds (the 3 baseline runs ride along with the
control in rounds 1 to 3), then one more round of 40 s with the sampler, then `delay 10ms loss 0%`, 40 s, 3
rounds. The sampled round is kept apart: its numbers are in the last table and not in the others, so that
every number of the main tables comes from runs without the sampler's extra load.

**The sampler.** Once a second in the client's namespace: `ss -tinm` of the outer connection (send queue,
not sent, segments in flight, cwnd, rto, round trip, send buffer), `tc -s` of `tun0`, `ip -s` of `tun0`
(`tx_dropped`); in the server's namespace the `Recv-Q` of the outer connection. Raw:
`runs/full/raw/<config>/sampled/sampler-loss1-01.tsv`.

## Proof that each knob was in effect

**Knob A on a live device (check P1).** A tun device that nobody reads (`d36q`, in `vl-client`), 6000 UDP
packets pushed in, then emptied: what comes out is what the queue held. One live device, the settings
follow each other (`runs/full/raw/txqueuelen-probe.json`):

| `ip link set txqueuelen` | txqueuelen read back | Packets the queue held | `tx_dropped` |
| :- | :- | :- | :- |
| (none: as the kernel made it) | 500 | 500 | 5500 |
| 64 | 64 | 64 | 5936 |
| 16 | 16 | 16 | 5984 |
| 500 | 500 | 500 | 5500 |
| 5000 | 5000 | 5000 | 1000 |

So the queue holds exactly `txqueuelen` packets, the default is 500, the length of a running device can be
changed in both directions, and a full queue drops (`held + tx_dropped = 6000` in every row). Source:
`kernel-excerpts.txt` (upstream v6.12.122): `tun_setup` sets `dev->tx_queue_len = TUN_READQ_SIZE` (500,
`include/uapi/linux/if_tun.h:25`); `tun_device_event` (`tun.c:3799`) handles `NETDEV_CHANGE_TX_QUEUE_LEN` with
`tun_queue_resize()` (`tun.c:3772`), which calls `ptr_ring_resize_multiple_bh(..., dev->tx_queue_len, ...)`
on every queue; `tun_net_xmit` (`tun.c:1086`) orphans the packet (`skb_orphan`, line 1144), so the sending
socket's accounting does not see the queue, and drops it with `dev_core_stats_tx_dropped_inc` when
`ptr_ring_produce` fails (lines 1148 to 1166). **Check K1** reads `txqueuelen` of `tun0` in both namespaces
before and after every one of the 87 runs: the client's is the configured value, the server's is 500.

**Knob B in the kernel (checks K2 and E1).** `ss` does not show the option, so **K2** asks the kernel: a
helper started in the namespace takes the program's sockets with `pidfd_getfd(2)` and calls
`getsockopt(TCP_NOTSENT_LOWAT)` on the one that talks to port 8443, in the client and in the server, before
and after every run. The value is 0 (not set; `tp->notsent_lowat`) or 32768, as configured, in all 87 runs
(`runs.json`: `knobs_before`, `knobs_after`; the table below). Nothing in the program under test takes part
in this reading, so it also proves that the controls have no limit. **E1** shows the effect in `ss -tin`: in
the sampled runs of the three B configurations the data written and not yet sent (`notsent`) never exceeded
33.6 kB (limit 32768 plus one segment), against 376 kB in the control (and 416 kB in A64, 215 kB in L5000).
`raw/<config>/proof-*.txt` hold `ip -d link show`, `ss -tinm` and the two variables of each program as
read from `/proc/<pid>/environ`.

| Config | Runs | txqueuelen of tun0 seen (client, server) | TCP_NOTSENT_LOWAT seen (client, server) |
| :- | :- | :- | :- |
| 0 | 17 | 500 | 0 |
| A64 | 14 | 64, 500 | 0 |
| B32k | 14 | 500 | 32768 |
| A64+B32k | 14 | 64, 500 | 32768 |
| A256+B32k | 14 | 256, 500 | 32768 |
| L5000 | 14 | 500, 5000 | 0 |

What the kernel documentation says about the option (`Documentation/networking/ip-sysctl.rst:1046-1055`,
v6.12.122): "A TCP socket can control the amount of unsent bytes in its write queue, thanks to
TCP_NOTSENT_LOWAT socket option. poll()/select()/epoll() reports POLLOUT events if the amount of unsent
bytes is below a per socket value, and if the write queue is not full. sendmsg() will also not add new
buffers if the limit is hit." In the code both go through `tcp_stream_memory_free()` (`tcp_ipv4.c:3482`):
`(write_seq - snd_nxt) << wake < tcp_notsent_lowat(tp)`. `sendmsg` uses wake 0 (`tcp.c:1162`): it stops at
the limit and, on a non-blocking socket, the program gets `EAGAIN` (`SSLWantWriteError`), which `Link.flush()`
already handles. `poll` uses wake 1 (`tcp.c:580`), so the socket is reported writable only below **half** the
limit (16 KiB for 32 KiB). A value of 0 per socket means "use the sysctl" (`tcp.h:2261`), and the sysctl
default is `UINT_MAX`.

## Result

Verdicts (`runs/full/verdicts.txt`, `runs/full.stdout`): K3a, L1, C0, P1, K3b, R1 to R6, K1, K2, E1, X1 and C1
to C4 all PASS, `RESULT: PASS, 19 of 19 checks (2780 s)`, exit code 0; the lab is removed and the T21 units
are still inactive. R1: 84 tunnel runs; R2: 3 baseline runs; R3: 57 runs with loss judged per qdisc; R4: 87
runs gave a result; R5: 30 runs; R6: at most 3.0 % busy.

Every cell is the median of the runs (5, 3 at 0 % loss), the smallest and the largest value in brackets. No
run was removed: every run passed K1, K2 and the T20 checks.

### 1 % loss, 10 ms each way, 40 s, tunnel, the client sends

| Config | n | Mbit/s | Inner mean RTT, ms | Inner largest RTT, ms | s without data (of 40) | Inner retrans. | Outer retrans. | tx_dropped client | Dropped % c0 | Dropped % s0 | CPU client % | CPU server % |
| :- | :- | :- | :- | :- | :- | :- | :- | :- | :- | :- | :- | :- |
| 0 | 5 | 5.6 (4.9 to 5.7) | 1053 (816 to 1251) | 1900 (1649 to 2167) | 17 (15 to 19) | 375 (267 to 518) | 231 (211 to 249) | 397 (267 to 518) | 1.04 (0.85 to 1.38) | 1.06 (0.98 to 1.24) | 2 (2 to 3) | 3 (3 to 3) |
| A64 | 5 | 5.5 (5.2 to 5.7) | 479 (362 to 523) | 774 (690 to 1067) | 9 (5 to 13) | 94 (62 to 290) | 222 (214 to 237) | 94 (62 to 290) | 1.16 (1.11 to 1.20) | 1.11 (0.99 to 1.13) | 2 (2 to 2) | 3 (3 to 3) |
| B32k | 5 | 5.5 (5.4 to 5.8) | 869 (826 to 909) | 1593 (1469 to 1800) | 16 (14 to 16) | 284 (214 to 289) | 218 (205 to 228) | 284 (233 to 312) | 1.19 (0.97 to 1.23) | 1.04 (0.93 to 1.09) | 2 (2 to 3) | 3 (3 to 4) |
| A64+B32k | 5 | 5.9 (5.7 to 6.4) | 263 (235 to 275) | 440 (406 to 681) | 1 (0 to 1) | 95 (35 to 194) | 210 (199 to 219) | 95 (35 to 194) | 1.12 (0.88 to 1.17) | 0.95 (0.84 to 1.03) | 3 (2 to 3) | 3 (3 to 4) |
| A256+B32k | 5 | 5.5 (5.0 to 5.9) | 569 (541 to 646) | 974 (930 to 1135) | 13 (13 to 17) | 89 (50 to 115) | 217 (212 to 240) | 100 (50 to 146) | 0.91 (0.85 to 1.05) | 1.03 (1.01 to 1.13) | 2 (2 to 3) | 3 (3 to 3) |
| L5000 | 5 | 5.8 (5.4 to 6.1) | 2384 (2288 to 2469) | 5073 (4650 to 5318) | 16 (15 to 18) | 0 (0 to 0) | 225 (221 to 244) | 0 (0 to 0) | 0.97 (0.91 to 1.17) | 0.94 (0.92 to 1.05) | 2 (2 to 3) | 3 (3 to 4) |

Baseline, no tunnel, same setting, 3 runs: 6.2 (5.7 to 6.4) Mbit/s, round trip 22 (22 to 24) ms, largest 31
(28 to 50) ms, 0 s without data, 194 (192 to 202) retransmits. `tx_dropped` of the server's `tun0` was 0 in
every run (only the acknowledgements pass there). "Inner retransmits" are those of iperf3's own connection,
"outer" those of the VPN's connection to port 8443, "dropped %" what each netem qdisc dropped (R3).

### 0 % loss, 10 ms each way, 40 s, tunnel, the client sends

| Config | n | Mbit/s | Inner mean RTT, ms | Inner largest RTT, ms | s without data (of 40) | Inner retrans. | Outer retrans. | tx_dropped client | CPU client % | CPU server % |
| :- | :- | :- | :- | :- | :- | :- | :- | :- | :- | :- |
| 0 | 3 | 316.5 (310.2 to 318.1) | 25 (24 to 25) | 29 (28 to 33) | 0 (0 to 0) | 2074 (1803 to 2701) | 2 (1 to 3) | 2074 (1803 to 2701) | 50 (49 to 51) | 53 (52 to 53) |
| A64 | 3 | 18.8 (17.8 to 18.9) | 24 (24 to 26) | 31 (29 to 109) | 0 (0 to 0) | 240 (208 to 294) | 3 (3 to 12) | 240 (208 to 294) | 5 (5 to 5) | 5 (5 to 5) |
| B32k | 3 | 293.6 (215.1 to 321.0) | 25 (24 to 26) | 33 (28 to 35) | 0 (0 to 0) | 561 (430 to 943) | 1 (1 to 5) | 561 (430 to 943) | 46 (33 to 51) | 48 (35 to 53) |
| A64+B32k | 3 | 19.1 (18.4 to 19.2) | 24 (23 to 24) | 26 (26 to 33) | 0 (0 to 0) | 175 (117 to 218) | 5 (1 to 8) | 175 (117 to 218) | 5 (5 to 5) | 5 (5 to 5) |
| A256+B32k | 3 | 85.5 (81.2 to 86.0) | 26 (26 to 26) | 31 (30 to 33) | 0 (0 to 0) | 236 (58 to 248) | 6 (3 to 15) | 236 (58 to 248) | 15 (15 to 16) | 17 (16 to 17) |
| L5000 | 3 | 492.2 (488.1 to 493.5) | 51 (49 to 51) | 63 (61 to 65) | 0 (0 to 0) | 0 (0 to 0) | 0 (0 to 3) | 0 (0 to 0) | 77 (76 to 78) | 78 (76 to 79) |

Dropped by netem at 0 %: 0.00 % on both qdiscs in every run (R3). The full table with the netem shares is in
`runs/full/summary.md`.

### No netem, iperf3 10 s, tunnel, the client sends (the throughput series of T20)

| Config | n | Mbit/s | All runs, in the order of the rounds | Inner retrans. | tx_dropped client | CPU client % | CPU server % |
| :- | :- | :- | :- | :- | :- | :- | :- |
| 0 | 5 | 532.0 (492.0 to 572.5) | 572 551 532 492 513 | 103 (82 to 225) | 103 (82 to 225) | 62 (61 to 63) | 83 (81 to 84) |
| A64 | 5 | 318.9 (310.4 to 330.6) | 331 320 319 314 310 | 3371 (3015 to 3991) | 3371 (3015 to 3991) | 45 (45 to 46) | 59 (59 to 60) |
| B32k | 5 | 544.2 (511.1 to 588.1) | 588 544 549 544 511 | 71 (46 to 88) | 71 (46 to 88) | 62 (61 to 64) | 83 (82 to 84) |
| A64+B32k | 5 | 319.4 (314.1 to 325.4) | 324 325 319 319 314 | 3493 (3061 to 4074) | 3504 (3061 to 4074) | 45 (45 to 45) | 60 (59 to 60) |
| A256+B32k | 5 | 487.3 (465.0 to 492.6) | 493 487 492 465 483 | 77 (35 to 333) | 77 (35 to 333) | 56 (55 to 57) | 76 (75 to 76) |
| L5000 | 5 | 584.6 (502.0 to 602.4) | 602 597 585 502 579 | 0 (0 to 0) | 0 (0 to 0) | 65 (64 to 66) | 94 (91 to 94) |

Neither program reached 100 % of a core in any run (94 % at most), as in T20; what limits the throughput was
not measured here either. What the table does show: `tx_dropped` of `tun0` equals the inner retransmits in 27
of these 30 runs and is higher by 10 to 19 in the other three, never lower (in all 84 tunnel runs: equal in 76,
higher by 3 to 58 in 8, lower in none), so every retransmit of iperf3's own connection has a drop at `tun0` as
its counterpart, as in T20.

### D36, per configuration against the control (`runs/full/summary.md`, last table)

Criterion (D36): the inner round trip under loss falls clearly (the ranges are apart and lower) **and** the
throughput without loss does not fall (the ranges overlap or it is higher). Both series without loss are
judged: no netem, and 0 % loss with 10 ms each way.

| Config | Inner mean RTT at 1 %, ms | Mbit/s at 1 % | Mbit/s, no netem | Mbit/s, 0 % loss | RTT falls clearly | Throughput without loss holds | Meets D36 |
| :- | :- | :- | :- | :- | :- | :- | :- |
| A64 | 479 vs 1053: lower, ranges apart | 5.5 vs 5.6: ranges overlap | 319 vs 532: lower, ranges apart | 19 vs 316: lower, ranges apart | yes | no | **no** |
| B32k | 869 vs 1053: ranges overlap | 5.5 vs 5.6: ranges overlap | 544 vs 532: ranges overlap | 294 vs 316: ranges overlap | no | yes | **no** |
| A64+B32k | 263 vs 1053: lower, ranges apart | 5.9 vs 5.6: ranges overlap | 319 vs 532: lower, ranges apart | 19 vs 316: lower, ranges apart | yes | no | **no** |
| A256+B32k | 569 vs 1053: lower, ranges apart | 5.5 vs 5.6: ranges overlap | 487 vs 532: ranges overlap | 85 vs 316: lower, ranges apart | yes | no | **no** |
| L5000 (control) | 2384 vs 1053: higher, ranges apart | 5.8 vs 5.6: ranges overlap | 585 vs 532: ranges overlap | 492 vs 316: higher, ranges apart | no | yes | no |

**The two verdicts, one sentence each.**

- *Does the inner round trip under loss fall clearly?* Yes with a shorter tun queue: 1053 ms (816 to 1251) at
  the default, 479 (362 to 523) at 64, 569 (541 to 646) at 256 with B, and 263 (235 to 275) at 64 with B, the
  ranges apart; B alone does not (869, 826 to 909, the ranges overlap), and the seconds without data fall from
  17 of 40 to 9 (A64) and to 1 (A64+B32k).
- *Does the throughput without loss fall?* Yes in every configuration with A: 19 against 316 Mbit/s at 0 %
  loss and 10 ms each way for 64 (a loss of 94 %), 85 for 256 with B (73 %), and without netem 319 against
  532 for 64 (40 %); only B alone and the long queue keep it (ranges overlap or higher). The throughput under
  1 % loss is the same everywhere (5.5 to 5.9 Mbit/s, all ranges overlap, and overlap with the baseline's
  6.2, 5.7 to 6.4, at 5.7).

**Decision per D36: no configuration qualifies, the code stays unchanged.** One reading is close: A256+B32k
without netem (487, 465 to 493, against 532, 492 to 573) overlaps the control's range by 0.6 Mbit/s although its
median is 8 % lower; it fails at 0 % loss with 10 ms, where the range is far apart (81 to 86 against 310 to
318).

### The negative control and the method (acceptance 4)

- **X1** (L5000, a queue ten times the default, must not shorten the round trip): it lengthens it, 2384 (2288
  to 2469) ms against 1053 (816 to 1251), and the largest round trip is 5073 ms against 1900. The method sees
  an effect in the direction that the hypothesis says, and not only in the direction that is wanted. The same
  control shows what the default costs without loss: at 10 ms each way and 0 % loss the control retransmits
  2074 (1803 to 2701) packets per run, all of them tail drops of `tun0` (`tx_dropped` equals the retransmits in all 18
  runs at 0 % loss), and carries 316 Mbit/s, while the queue of 5000 packets drops nothing and carries 492 Mbit/s (ranges
  apart). This was the open question of T20 (item 5, "probably part of why the tunnel reaches only 276
  Mbit/s at 20 ms"): it is now measured, and the length of the tun queue is a main part of it in this lab.
- **K1, K2, K3a, K3b**: each knob is read back from the kernel in every run. **They can fail**: see the
  breakages below.

## Where the data waits now (the sampler, `runs/full/summary.md`)

One run per configuration, 1 % loss, 40 s, sampled once a second at the client (`raw/<config>/sampled/`):

| Config | Mbit/s | Send queue median / largest, kB | Not sent median / largest, kB | Send buffer largest, kB | Segments in flight, largest | Server Recv-Q largest, kB | tun0 qdisc backlog, packets | tun0 tx_dropped | Inner retrans. | Inner mean RTT, ms | s without data |
| :- | :- | :- | :- | :- | :- | :- | :- | :- | :- | :- | :- |
| 0 | 5.9 | 385 / 390 | 365 / 376 | 644 | 38 | 17 | 0 | 388 | 388 | 1145 | 16 |
| A64 | 6.1 | 424 / 425 | 403 / 416 | 705 | 31 | 14 | 0 | 244 | 244 | 584 | 14 |
| B32k | 5.9 | 49 / 84 | 33 / 33 | 1201 | 46 | 0 | 0 | 236 | 236 | 800 | 14 |
| A64+B32k | 5.8 | 51 / 118 | 33 / 34 | 722 | 70 | 3 | 0 | 183 | 183 | 260 | 1 |
| A256+B32k | 5.5 | 49 / 71 | 33 / 34 | 313 | 30 | 0 | 0 | 145 | 145 | 614 | 14 |
| L5000 | 5.7 | 225 / 232 | 203 / 215 | 374 | 45 | 0 | 0 | 0 | 0 | 2586 | 16 |

And the round trip by phase of the five unsampled 1 % runs (the mean of each run's seconds, then median and
range over the runs, ms):

| Config | Seconds 0 to 10 | Seconds 10 to 40 |
| :- | :- | :- |
| 0 | 345 (290 to 603) | 1215 (991 to 1466) |
| A64 | 278 (188 to 301) | 556 (388 to 605) |
| B32k | 368 (276 to 415) | 1036 (965 to 1097) |
| A64+B32k | 199 (138 to 280) | 273 (267 to 296) |
| A256+B32k | 354 (277 to 641) | 639 (628 to 648) |
| L5000 | 375 (348 to 721) | 3051 (2914 to 3161) |

What this shows, and what is inference:

1. **Read directly.** (a) In the default the outer connection's send queue is about 385 kB, 95 % of it not yet
   sent (365 kB); at the rate of the run (5.9 Mbit/s, 737 kB/s) that is 0.5 s. With B it is 49 kB (0.07 s), and
   `notsent` stops at 33.5 kB. (b) The qdisc of `tun0` is `fq_codel` and it never held a packet (0 in all 242
   samples): the tun driver drops when its own queue is full and does not stop the device, so the qdisc
   sees nothing. All of the `tun0` queue is the driver's ring of `txqueuelen` packets, and the ring is where
   the drops happen: `tx_dropped` equals the inner retransmits in 76 of the 84 tunnel runs and is never lower
   (see above), as in T20 (A64 sampled: 244 and 244). (c) The outer connection's own round trip stays at 21 ms (median) in every
   run, and the server's `Recv-Q` is at most 17 kB: nothing waits in front of the server's program.
2. **Inferred, not measured (the ring and the program's buffer cannot be read from outside).** If the ring
   were full it would hold `txqueuelen` x 1400 bytes; at the rate of an average run, 5.6 Mbit/s (700 kB/s),
   that is 1.0 s for 500 packets, 0.13 s for 64, 0.51 s for 256 and 10 s for 5000; the program's buffer
   (`OUTPUT_LIMIT` 128 KiB) is at most 0.19 s, the socket's `notsent` 0.5 s by default and 0.05 s with B, the
   WAN 0.02 s. The mean round trips follow the sum of what the knobs bound: 64 with B bounds the three
   queues to 0.13 + 0.19 + 0.05 + 0.02 = 0.39 s, and the measured mean is 0.26 s; the default bounds them to
   about 1.0 + 0.19 + 0.5 + 0.02 = 1.7 s, and the measured mean is 1.05 s (the ring is not always full: it
   overflows now and then, `tx_dropped`). The order of the effects is consistent with this: shortening only
   the ring (A64) takes away about 0.55 s, only the socket's queue (B) about 0.18 s, both about 0.8 s.
3. **Why B alone does little.** The inner TCP is loss-based and fills the sum of all queues until the first
   place that drops, which is the ring of `tun0`. Taking 330 kB away from the socket's queue lets the program
   read `tun0` faster, so it moves into the ring and the program's buffer: the data waits in another
   place. That is a reading that fits the numbers (the round trip falls by 0.18 s and not by 0.5 s;
   `tx_dropped` of B32k, 284 (233 to 312), is in the range of the control's 397 (267 to 518)), not a measurement of the ring.
4. **Where the stalls come from was not measured.** The seconds without data fall from 17 to 1 of 40 only when
   the sum of the queues is small (A64+B32k); with the ring alone short (A64: 9) or the socket's queue alone
   short (B32k: 16) they stay. The data fits "stalls need a long standing queue", but the mechanism (the inner
   connection's retransmission timer against the outer connection's recovery) was not examined.

## What this means for "TCP over TCP" (for the specification and Presentation II)

- **The average throughput does not collapse, and the queues do not change it.** At 1 % loss every
  configuration carries 5.5 to 5.9 Mbit/s (the baseline without tunnel 6.2, 5.7 to 6.4). T20's statement stands.
- **A large part of the one-second round trip is a standing queue that the inner connection builds itself**,
  not a fault of the outer connection: bounding the three queues in front of the WAN (64 packets, 32 KiB) took
  the mean inner round trip from 1053 ms to 263 ms (75 %), the largest from 1900 to 440 ms and the seconds
  without data from 17 to 1 of 40, at the same throughput under loss. The head-of-line blocking of the outer
  connection, which the standard account of TCP over TCP names, is what is left of the 263 ms next to the
  program's buffer, and it was not measured separately.
- **A fixed number of packets cannot be right for both loss and no loss.** The queue that gives 0.26 s under
  1 % loss costs 94 % of the throughput at 10 ms each way without loss (19 against 316 Mbit/s): the inner
  TCP sends bursts and needs a queue of the order of the bandwidth-delay product (about 1.3 MB, 900 packets,
  at 500 Mbit/s and 20 ms), and the default of 500 packets is already shorter than that (2074 tail drops per
  run, 316 against 492 Mbit/s with 5000). A limit in time and not in packets (what AQM does) would be the
  natural remedy; it was not tried.
- Lab figures, one stream, one direction, one loss pattern, 20 ms round trip.

## Recommendation: adopt nothing

- **A (a short `txqueuelen`): do not adopt.** It shortens the round trip (a clear, ranges-apart effect for 64
  and 256) but costs 40 % of the throughput without netem at 64, and 73 to 94 % at 10 ms each way. D36's second
  condition fails.
- **B (`TCP_NOTSENT_LOWAT` 32 KiB): do not adopt on this evidence.** It does not hurt the throughput without
  loss (544 against 532, 294 against 316, ranges overlap), the programs are happy with it (`SSLWantWriteError`
  is handled), and it moves 330 kB out of the socket, but the round trip falls by 17 % with ranges that overlap
  the control's (869, 826 to 909 against 1053, 816 to 1251): D36's first condition is not met. With the
  control's range of 816 to 1251 five runs are too few to separate a 17 % effect; more runs might, and the
  condition would then be met, but that was not measured.
- **A and B together: do not adopt.** The best combination, A64+B32k, is the only one that really shortens the
  stalls, and it loses 40 % without netem and 94 % at 20 ms.
- **To revisit this:** the knob that matters is the length of the `tun0` queue in time, not in
  packets. A code change would be in `src/busvpn/tun.py` (`_configure`), `TunDevice` would set the queue
  length, and it would be tested with `tests/integration` (a throughput test at 10 ms delay, and a
  round-trip test under loss), the way this directory measures it. That is not a recommendation to do so:
  on this evidence no value of the packet count meets D36, and the default of 500 already limits the throughput
  at 20 ms (see above). An operator who knows the round trip of the line can set `txqueuelen` with `ip link`
  without a code change; that could be one sentence in the user manual, and that is a decision for the authors.

## Outliers, not removed

- **1 %, the control's inner round trip: 816 to 1251 ms** (runs in the order of the rounds: 1053, 994, 816, 1061,
  1251). The widest range of the table, and it is what makes B32k "overlap". Not explained.
- **0 % loss, B32k, round 2: 215 Mbit/s** against 294 and 321 (CPU of the client 33 % against 51 %). Not
  explained; one run of three. Without it the range would be 294 to 321, still overlapping the control's 310
  to 318, so the verdict does not depend on it.
- **No netem: the first round is the fastest in every configuration** (control 572, 551, 532, 492, 513; A64 331 ...
  310; L5000 602 ... 579, with 502 in round 4). The same drift of the VM as in T20 ("the fifth run is slower than
  the first"); the rotating order spreads it over the configurations (round 1 starts with the control, round 2
  with A64, and so on), but the control meets the fast first round once and A256+B32k the slow fifth. The
  overlap of 0.6 Mbit/s of A256+B32k with the control must be read with this in mind.
- **1 %, A64, inner retransmits 62 to 290**, one run with 290; **A256+B32k without netem, one run with 333
  retransmits** (the others 35 to 82): not explained.
- **A pilot in quick mode (runs of 3 to 5 s, one run per cell, not kept) suggested that B32k doubles the throughput at 0 %
  loss (319 against 166 Mbit/s).** The full run shows 294 against 316 Mbit/s. Short runs and n = 1 mislead.

## Can the checks fail?

`breakages.py --break NAME` runs `d36.py` in quick mode (three configurations, no evidence) with one function
replaced; the check that it targets must FAIL and the others stay PASS. Exit code 1, the namespaces empty and no
`t20-*` directory left after each (`runs/exit-codes.txt`).

| `--break` | What is damaged | Result (`runs/break-NAME/verdicts.txt`) |
| :- | :- | :- |
| `knob-a-not-applied` | `ip link set txqueuelen` is skipped, the run claims 64 | **K1 FAIL**, 4 of 13: "txqueuelen of tun0 in client before is 500, not 64"; K2, E1 and the rest PASS |
| `knob-b-not-applied` | the variable of the patch is not given to the programs | **K2 FAIL**, 4 of 13: "TCP_NOTSENT_LOWAT in client before is 0, not 32768" (and the server); **E1 FAIL**: "B32k #1: not sent reached 249542 bytes, the limit is 32768"; K1 PASS |
| `unpatched-copy` | the copy of `src/` is made without `patch.diff`, the variable is set | **K3a FAIL**: "the added lines differ from patch.diff"; **K2 FAIL** (the sockets have 0); **E1 FAIL** (not sent reached 294741 bytes) |

`breakages.py --selftest` (`runs/selftest.txt`, exit code 0) calls the judgement of X1 and E1 with made-up
numbers in both directions: X1 passes when the long queue is worse or the same and FAILS when its round trip is
lower; E1 passes when the limit held and the control was above it, and FAILS when the limit was exceeded, when
the control stayed below it too (the test could not see an effect) and when there is no sampled run. Checks
**without** a breakage of their own: L1, C0, R1 to R6 (they are T20's, each shown to fail there), P1 (not
broken: its arithmetic `held == txqueuelen` and `held + dropped == sent` would fail on any other behaviour of
the kernel), K3b, C1 to C4.

## Not measured

- **The other direction (`-R`, the server sends).** Knob A would then be on the server's `tun0`, and B is
  already on both ends. The code change of a `txqueuelen` in `tun.py` would reach both ends; with 64 on the
  server the acknowledgements of an upload would be dropped by the same ring (a quick run with 64 on both
  ends, not kept, showed `tx_dropped` of the server of up to 94 per 3 to 5 s run). Not in the evidence.
- **Other loss rates (0.5, 2 %), other delays, bursty loss, several streams, other values** than 64, 256, 500,
  5000 and 32 KiB; only one more point was allowed. Values between 256 and 500 were not tried; the data
  (85 Mbit/s at 256, 316 at 500, at 0 % loss) and the round trips (569 at 256 with B, 1053 at 500) leave no room
  for a value that meets both, but that is an interpolation.
- **The occupancy of the `tun0` ring and of the program's buffer** (not readable from outside). The split of the
  round trip into the queues is an inference from the knobs (above). `OUTPUT_LIMIT` (queue 2) was not varied.
- **The receiving side of the outer connection under loss** (the head-of-line blocking) and the cause of
  the stalls.
- **Whether the CPU limits the throughput**, and **two machines** (T23).
- **A time-based limit (AQM) in the program or the qdisc.** Not tried.

## Files

| Path | Content |
| :- | :- |
| `d36.py` | the script: lab, runs, knobs, sampler, checks, tables |
| `patch.diff` | the patch for knob B (applied to a copy of `src/`, never to `src/`) |
| `breakages.py` | the breakages and the selftest of the judgement |
| `kernel-excerpts.txt` | the lines of the kernel (v6.12.122) that are quoted above, with their file names and line numbers |
| `runs/full/` | the run: `verdicts.txt` (checks and one line per run), `summary.md` (the tables), `runs.json` (everything that was measured, per run: counters, CPU, round trips, knobs before and after, `tx_dropped`, the sampler's summary), `raw/<config>/` (iperf3's JSON of every run, `proof-*.txt`), `raw/<config>/sampled/` (the sampled run and its TSV), `raw/txqueuelen-probe.json` (P1), `raw/control-no-tunnel.json` (C0), `raw/commands.txt`, `lab/` (logs of the programs) |
| `runs/full.stdout`, `runs/full.time` | what the command printed and `time` of it |
| `runs/break-*/`, `runs/break-*.stdout`, `runs/selftest.txt`, `runs/exit-codes.txt` | the breakages, the selftest and the exit codes |

`proof-<series>-loss<L>.txt` is written in round 1 of each series (`loss` is the series name of the 0 % and 1 %
runs, `<L>` the loss in percent). The key file of the PKI never existed outside the throwaway directory; no
capture was made and no key log exists.

## Safety of the run

The lab is `vl-*` only. The real system was read before and after (`ip -br link`, `ip route`, `ip_forward`,
`tcp_no_metrics_save`, and `systemctl is-active` of `busvpn-server.service` and `busvpn-lan.service`, which were
inactive and stayed so; no namespace `busvpn-lan`): C3 and C4 PASS. `net.ipv4.tcp_no_metrics_save` was set
inside the three namespaces only, as in T20. `ip link set ... txqueuelen` and the tun probe ran inside
`vl-client` and `vl-server`; the helper that read the sockets (`pidfd_getfd`) ran there too and only read.
