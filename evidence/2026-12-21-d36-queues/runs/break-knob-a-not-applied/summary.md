# D36: queues in front of the WAN, 2026-12-21T17:26:07+01:00

Namespace lab, one VM, 2 CPUs; client, server, LAN host and iperf3 share the same CPUs. These are lab figures and not network figures.

Commit 6151d97, tree clean; the evidence directory has uncommitted files. QUICK MODE, NOT EVIDENCE.

- kernel 6.12.122+deb13-amd64; Python 3.13.5; iperf 3.18 (cJSON 1.7.15); ss utility, iproute2-6.15.0
- 2 CPUs (AMD Ryzen 7 7730U with Radeon Graphics), 4016004 kB memory, load average 0.35 at the start, tcp_congestion_control cubic
- plan: plain 1 runs of 3 s; loss 1 % 1 runs and 0 % 1 runs of 5 s; baseline 1 runs; sampled round yes; configurations 0, A64, B32k

Every cell is the median of the runs with the smallest and the largest value in brackets. n is the number of runs that count (no error, no failed check). Runs of the sampled round are not in these tables (they are in the last table).

## 1 % loss each way, 10 ms each way, 40 s, tunnel, client sends

| Config | n | Mbit/s | Inner mean RTT, ms | Inner largest RTT, ms | s without data (of 5) | Inner retrans. | Outer retrans. | tx_dropped client | Dropped % c0 | Dropped % s0 | CPU client % | CPU server % |
| :- | :- | :- | :- | :- | :- | :- | :- | :- | :- | :- | :- | :- |
| 0 | 1 | 6.8 (6.8 to 6.8) | 328 (328 to 328) | 512 (512 to 512) | 0 (0 to 0) | 0 (0 to 0) | 33 (33 to 33) | 0 (0 to 0) | 0.88 (0.88 to 0.88) | 0.89 (0.89 to 0.89) | 3 (3 to 3) | 4 (4 to 4) |
| A64 | 0 | - | - | - | - | - | - | - | - | - | - | - |
| B32k | 1 | 5.2 (5.2 to 5.2) | 215 (215 to 215) | 349 (349 to 349) | 0 (0 to 0) | 0 (0 to 0) | 28 (28 to 28) | 0 (0 to 0) | 1.69 (1.69 to 1.69) | 1.04 (1.04 to 1.04) | 2 (2 to 2) | 3 (3 to 3) |

## 0 % loss, 10 ms each way, 40 s, tunnel, client sends

| Config | n | Mbit/s | Inner mean RTT, ms | Inner largest RTT, ms | s without data (of 5) | Inner retrans. | Outer retrans. | tx_dropped client | Dropped % c0 | Dropped % s0 | CPU client % | CPU server % |
| :- | :- | :- | :- | :- | :- | :- | :- | :- | :- | :- | :- | :- |
| 0 | 1 | 355.7 (355.7 to 355.7) | 24 (24 to 24) | 28 (28 to 28) | 0 (0 to 0) | 187 (187 to 187) | 0 (0 to 0) | 187 (187 to 187) | 0.00 (0.00 to 0.00) | 0.00 (0.00 to 0.00) | 54 (54 to 54) | 57 (57 to 57) |
| A64 | 0 | - | - | - | - | - | - | - | - | - | - | - |
| B32k | 1 | 261.3 (261.3 to 261.3) | 24 (24 to 24) | 25 (25 to 25) | 0 (0 to 0) | 112 (112 to 112) | 0 (0 to 0) | 112 (112 to 112) | 0.00 (0.00 to 0.00) | 0.00 (0.00 to 0.00) | 39 (39 to 39) | 43 (43 to 43) |

## No netem, iperf3 10 s, tunnel, client sends (the throughput series of T20)

| Config | n | Mbit/s | All runs, sorted | Inner retrans. | tx_dropped client | CPU client % | CPU server % |
| :- | :- | :- | :- | :- | :- | :- | :- |
| 0 | 1 | 570.0 (570.0 to 570.0) | 570 | 18 (18 to 18) | 18 (18 to 18) | 61 (61 to 61) | 82 (82 to 82) |
| A64 | 0 | - |  | - | - | - | - |
| B32k | 1 | 570.7 (570.7 to 570.7) | 571 | 30 (30 to 30) | 30 (30 to 30) | 61 (61 to 61) | 84 (84 to 84) |

## Baseline (no tunnel), 1 % loss, 10 ms each way, 40 s

| n | Mbit/s | Mean RTT, ms | Largest RTT, ms | s without data | Retrans. | Dropped % c0 | Dropped % s0 |
| :- | :- | :- | :- | :- | :- | :- | :- |
| 1 | 6.9 (6.9 to 6.9) | 21 (21 to 21) | 23 (23 to 23) | 0 (0 to 0) | 27 (27 to 27) | 1.01 (1.01 to 1.01) | 0.87 (0.87 to 0.87) |

## Where the data waits: the sampled runs (1 % loss, 40 s, one run per configuration)

| Config | Run | Mbit/s | Send queue median / largest, kB | Not sent median / largest, kB | Send buffer largest, kB | Segments in flight, largest | cwnd median | Outer RTT median / largest, ms | Server Recv-Q median / largest, kB | tun0 tx_dropped | Inner retrans. | Inner mean RTT, ms | s without data |
| :- | :- | :- | :- | :- | :- | :- | :- | :- | :- | :- | :- | :- | :- |
| 0 | 1 | 5.1 | 103 / 126 | 89 / 112 | 209 | 26 | 10 | 22 / 27 | 0 / 0 | 0 | 0 | 204 | 0 |
| A64 | 1 | 5.4 | 114 / 225 | 99 / 200 | 374 | 17 | 10 | 22 / 23 | 0 / 0 | 0 | 0 | 218 | 0 |
| B32k | 1 | 5.6 | 40 / 74 | 23 / 33 | 191 | 28 | 10 | 21 / 23 | 0 / 0 | 0 | 0 | 182 | 0 |

## Inner round trip by phase of the 1 % runs, mean of each run's seconds, ms

| Config | n | Seconds 0 to 10 | Seconds 10 to 40 |
| :- | :- | :- | :- |
| 0 | 1 | 328 (328 to 328) | - |
| A64 | 0 | - | - |
| B32k | 1 | 215 (215 to 215) | - |

## Knobs read back from the kernel (every run, before and after)

| Config | Runs | txqueuelen of tun0 seen (client, server) | TCP_NOTSENT_LOWAT seen (client, server) |
| :- | :- | :- | :- |
| 0 (control, the defaults) | 5 | 500 | 0 |
| A64 (A: tun queue of 64 packets) | 4 | 500 | 0 |
| B32k (B: not-sent limit of 32 KiB) | 4 | 500 | 32768 |

## D36, per configuration against the control (0)

Criterion: the inner round trip under loss falls clearly (the ranges are apart and lower) and the throughput without loss does not fall (the ranges overlap or it is higher). Both throughput series without loss are judged: no netem, and 0 % loss with 10 ms each way.

| Config | Inner mean RTT at 1 %, ms | Mbit/s at 1 % | Mbit/s, no netem | Mbit/s, 0 % loss | RTT falls clearly | Throughput without loss holds | Meets D36 |
| :- | :- | :- | :- | :- | :- | :- | :- |
| A64 | - | - | - | - | no | yes | no |
| B32k | 215 vs 328: lower, ranges apart | 5.2 vs 6.8: lower, ranges apart | 571 vs 570: higher, ranges apart | 261 vs 356: lower, ranges apart | yes | no | no |

