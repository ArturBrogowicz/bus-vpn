# D36: queues in front of the WAN, 2026-12-21T17:27:38+01:00

Namespace lab, one VM, 2 CPUs; client, server, LAN host and iperf3 share the same CPUs. These are lab figures and not network figures.

Commit 6151d97, tree clean; the evidence directory has uncommitted files. QUICK MODE, NOT EVIDENCE.

- kernel 6.12.122+deb13-amd64; Python 3.13.5; iperf 3.18 (cJSON 1.7.15); ss utility, iproute2-6.15.0
- 2 CPUs (AMD Ryzen 7 7730U with Radeon Graphics), 4016004 kB memory, load average 0.33 at the start, tcp_congestion_control cubic
- plan: plain 1 runs of 3 s; loss 1 % 1 runs and 0 % 1 runs of 5 s; baseline 1 runs; sampled round yes; configurations 0, A64, B32k

Every cell is the median of the runs with the smallest and the largest value in brackets. n is the number of runs that count (no error, no failed check). Runs of the sampled round are not in these tables (they are in the last table).

## 1 % loss each way, 10 ms each way, 40 s, tunnel, client sends

| Config | n | Mbit/s | Inner mean RTT, ms | Inner largest RTT, ms | s without data (of 5) | Inner retrans. | Outer retrans. | tx_dropped client | Dropped % c0 | Dropped % s0 | CPU client % | CPU server % |
| :- | :- | :- | :- | :- | :- | :- | :- | :- | :- | :- | :- | :- |
| 0 | 1 | 7.2 (7.2 to 7.2) | 364 (364 to 364) | 649 (649 to 649) | 0 (0 to 0) | 0 (0 to 0) | 38 (38 to 38) | 0 (0 to 0) | 0.59 (0.59 to 0.59) | 0.98 (0.98 to 0.98) | 3 (3 to 3) | 4 (4 to 4) |
| A64 | 1 | 5.9 (5.9 to 5.9) | 187 (187 to 187) | 215 (215 to 215) | 0 (0 to 0) | 33 (33 to 33) | 34 (34 to 34) | 33 (33 to 33) | 1.13 (1.13 to 1.13) | 1.15 (1.15 to 1.15) | 2 (2 to 2) | 3 (3 to 3) |
| B32k | 0 | - | - | - | - | - | - | - | - | - | - | - |

## 0 % loss, 10 ms each way, 40 s, tunnel, client sends

| Config | n | Mbit/s | Inner mean RTT, ms | Inner largest RTT, ms | s without data (of 5) | Inner retrans. | Outer retrans. | tx_dropped client | Dropped % c0 | Dropped % s0 | CPU client % | CPU server % |
| :- | :- | :- | :- | :- | :- | :- | :- | :- | :- | :- | :- | :- |
| 0 | 1 | 386.4 (386.4 to 386.4) | 27 (27 to 27) | 37 (37 to 37) | 0 (0 to 0) | 1840 (1840 to 1840) | 0 (0 to 0) | 1840 (1840 to 1840) | 0.00 (0.00 to 0.00) | 0.00 (0.00 to 0.00) | 60 (60 to 60) | 61 (61 to 61) |
| A64 | 1 | 19.4 (19.4 to 19.4) | 23 (23 to 23) | 23 (23 to 23) | 0 (0 to 0) | 35 (35 to 35) | 0 (0 to 0) | 35 (35 to 35) | 0.00 (0.00 to 0.00) | 0.00 (0.00 to 0.00) | 5 (5 to 5) | 6 (6 to 6) |
| B32k | 0 | - | - | - | - | - | - | - | - | - | - | - |

## No netem, iperf3 10 s, tunnel, client sends (the throughput series of T20)

| Config | n | Mbit/s | All runs, sorted | Inner retrans. | tx_dropped client | CPU client % | CPU server % |
| :- | :- | :- | :- | :- | :- | :- | :- |
| 0 | 1 | 542.0 (542.0 to 542.0) | 542 | 80 (80 to 80) | 80 (80 to 80) | 60 (60 to 60) | 80 (80 to 80) |
| A64 | 1 | 330.7 (330.7 to 330.7) | 331 | 1315 (1315 to 1315) | 1315 (1315 to 1315) | 45 (45 to 45) | 60 (60 to 60) |
| B32k | 0 | - |  | - | - | - | - |

## Baseline (no tunnel), 1 % loss, 10 ms each way, 40 s

| n | Mbit/s | Mean RTT, ms | Largest RTT, ms | s without data | Retrans. | Dropped % c0 | Dropped % s0 |
| :- | :- | :- | :- | :- | :- | :- | :- |
| 1 | 8.5 (8.5 to 8.5) | 22 (22 to 22) | 24 (24 to 24) | 0 (0 to 0) | 41 (41 to 41) | 0.72 (0.72 to 0.72) | 1.07 (1.07 to 1.07) |

## Where the data waits: the sampled runs (1 % loss, 40 s, one run per configuration)

| Config | Run | Mbit/s | Send queue median / largest, kB | Not sent median / largest, kB | Send buffer largest, kB | Segments in flight, largest | cwnd median | Outer RTT median / largest, ms | Server Recv-Q median / largest, kB | tun0 tx_dropped | Inner retrans. | Inner mean RTT, ms | s without data |
| :- | :- | :- | :- | :- | :- | :- | :- | :- | :- | :- | :- | :- | :- |
| 0 | 1 | 6.2 | 114 / 130 | 103 / 109 | 218 | 16 | 15 | 21 / 25 | 0 / 0 | 0 | 0 | 213 | 0 |
| A64 | 1 | 7.0 | 190 / 243 | 177 / 228 | 418 | 27 | 11 | 21 / 25 | 0 / 0 | 0 | 0 | 266 | 0 |
| B32k | 1 | 6.5 | 140 / 264 | 125 / 250 | 809 | 16 | 10 | 22 / 700 | 0 / 8 | 0 | 0 | 314 | 0 |

## Inner round trip by phase of the 1 % runs, mean of each run's seconds, ms

| Config | n | Seconds 0 to 10 | Seconds 10 to 40 |
| :- | :- | :- | :- |
| 0 | 1 | 364 (364 to 364) | - |
| A64 | 1 | 187 (187 to 187) | - |
| B32k | 0 | - | - |

## Knobs read back from the kernel (every run, before and after)

| Config | Runs | txqueuelen of tun0 seen (client, server) | TCP_NOTSENT_LOWAT seen (client, server) |
| :- | :- | :- | :- |
| 0 (control, the defaults) | 5 | 500 | 0 |
| A64 (A: tun queue of 64 packets) | 4 | 64, 500 | 0 |
| B32k (B: not-sent limit of 32 KiB) | 4 | 500 | 0 |

## D36, per configuration against the control (0)

Criterion: the inner round trip under loss falls clearly (the ranges are apart and lower) and the throughput without loss does not fall (the ranges overlap or it is higher). Both throughput series without loss are judged: no netem, and 0 % loss with 10 ms each way.

| Config | Inner mean RTT at 1 %, ms | Mbit/s at 1 % | Mbit/s, no netem | Mbit/s, 0 % loss | RTT falls clearly | Throughput without loss holds | Meets D36 |
| :- | :- | :- | :- | :- | :- | :- | :- |
| A64 | 187 vs 364: lower, ranges apart | 5.9 vs 7.2: lower, ranges apart | 331 vs 542: lower, ranges apart | 19 vs 386: lower, ranges apart | yes | no | no |
| B32k | - | - | - | - | no | yes | no |

