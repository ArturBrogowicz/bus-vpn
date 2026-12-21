# D36: queues in front of the WAN, 2026-12-21T17:29:08+01:00

Namespace lab, one VM, 2 CPUs; client, server, LAN host and iperf3 share the same CPUs. These are lab figures and not network figures.

Commit 6151d97, tree clean; the evidence directory has uncommitted files. QUICK MODE, NOT EVIDENCE.

- kernel 6.12.122+deb13-amd64; Python 3.13.5; iperf 3.18 (cJSON 1.7.15); ss utility, iproute2-6.15.0
- 2 CPUs (AMD Ryzen 7 7730U with Radeon Graphics), 4016004 kB memory, load average 0.39 at the start, tcp_congestion_control cubic
- plan: plain 1 runs of 3 s; loss 1 % 1 runs and 0 % 1 runs of 5 s; baseline 1 runs; sampled round yes; configurations 0, A64, B32k

Every cell is the median of the runs with the smallest and the largest value in brackets. n is the number of runs that count (no error, no failed check). Runs of the sampled round are not in these tables (they are in the last table).

## 1 % loss each way, 10 ms each way, 40 s, tunnel, client sends

| Config | n | Mbit/s | Inner mean RTT, ms | Inner largest RTT, ms | s without data (of 5) | Inner retrans. | Outer retrans. | tx_dropped client | Dropped % c0 | Dropped % s0 | CPU client % | CPU server % |
| :- | :- | :- | :- | :- | :- | :- | :- | :- | :- | :- | :- | :- |
| 0 | 1 | 6.3 (6.3 to 6.3) | 202 (202 to 202) | 317 (317 to 317) | 0 (0 to 0) | 0 (0 to 0) | 35 (35 to 35) | 0 (0 to 0) | 1.13 (1.13 to 1.13) | 1.05 (1.05 to 1.05) | 3 (3 to 3) | 3 (3 to 3) |
| A64 | 1 | 7.4 (7.4 to 7.4) | 127 (127 to 127) | 220 (220 to 220) | 0 (0 to 0) | 101 (101 to 101) | 32 (32 to 32) | 101 (101 to 101) | 1.15 (1.15 to 1.15) | 0.88 (0.88 to 0.88) | 3 (3 to 3) | 4 (4 to 4) |
| B32k | 0 | - | - | - | - | - | - | - | - | - | - | - |

## 0 % loss, 10 ms each way, 40 s, tunnel, client sends

| Config | n | Mbit/s | Inner mean RTT, ms | Inner largest RTT, ms | s without data (of 5) | Inner retrans. | Outer retrans. | tx_dropped client | Dropped % c0 | Dropped % s0 | CPU client % | CPU server % |
| :- | :- | :- | :- | :- | :- | :- | :- | :- | :- | :- | :- | :- |
| 0 | 1 | 301.8 (301.8 to 301.8) | 25 (25 to 25) | 27 (27 to 27) | 0 (0 to 0) | 666 (666 to 666) | 0 (0 to 0) | 666 (666 to 666) | 0.00 (0.00 to 0.00) | 0.00 (0.00 to 0.00) | 48 (48 to 48) | 50 (50 to 50) |
| A64 | 1 | 19.6 (19.6 to 19.6) | 24 (24 to 24) | 27 (27 to 27) | 0 (0 to 0) | 28 (28 to 28) | 0 (0 to 0) | 28 (28 to 28) | 0.00 (0.00 to 0.00) | 0.00 (0.00 to 0.00) | 5 (5 to 5) | 6 (6 to 6) |
| B32k | 0 | - | - | - | - | - | - | - | - | - | - | - |

## No netem, iperf3 10 s, tunnel, client sends (the throughput series of T20)

| Config | n | Mbit/s | All runs, sorted | Inner retrans. | tx_dropped client | CPU client % | CPU server % |
| :- | :- | :- | :- | :- | :- | :- | :- |
| 0 | 1 | 588.6 (588.6 to 588.6) | 589 | 9 (9 to 9) | 9 (9 to 9) | 62 (62 to 62) | 86 (86 to 86) |
| A64 | 1 | 323.0 (323.0 to 323.0) | 323 | 1190 (1190 to 1190) | 1205 (1205 to 1205) | 45 (45 to 45) | 59 (59 to 59) |
| B32k | 0 | - |  | - | - | - | - |

## Baseline (no tunnel), 1 % loss, 10 ms each way, 40 s

| n | Mbit/s | Mean RTT, ms | Largest RTT, ms | s without data | Retrans. | Dropped % c0 | Dropped % s0 |
| :- | :- | :- | :- | :- | :- | :- | :- |
| 1 | 6.3 (6.3 to 6.3) | 21 (21 to 21) | 22 (22 to 22) | 0 (0 to 0) | 28 (28 to 28) | 1.26 (1.26 to 1.26) | 1.02 (1.02 to 1.02) |

## Where the data waits: the sampled runs (1 % loss, 40 s, one run per configuration)

| Config | Run | Mbit/s | Send queue median / largest, kB | Not sent median / largest, kB | Send buffer largest, kB | Segments in flight, largest | cwnd median | Outer RTT median / largest, ms | Server Recv-Q median / largest, kB | tun0 tx_dropped | Inner retrans. | Inner mean RTT, ms | s without data |
| :- | :- | :- | :- | :- | :- | :- | :- | :- | :- | :- | :- | :- | :- |
| 0 | 1 | 6.3 | 88 / 126 | 64 / 111 | 209 | 22 | 10 | 21 / 22 | 0 / 0 | 0 | 0 | 181 | 0 |
| A64 | 1 | 6.1 | 132 / 152 | 119 / 140 | 252 | 16 | 10 | 21 / 21 | 0 / 0 | 6 | 6 | 191 | 0 |
| B32k | 1 | 6.0 | 178 / 311 | 165 / 295 | 574 | 17 | 9 | 21 / 23 | 0 / 0 | 0 | 0 | 333 | 0 |

## Inner round trip by phase of the 1 % runs, mean of each run's seconds, ms

| Config | n | Seconds 0 to 10 | Seconds 10 to 40 |
| :- | :- | :- | :- |
| 0 | 1 | 202 (202 to 202) | - |
| A64 | 1 | 127 (127 to 127) | - |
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
| A64 | 127 vs 202: lower, ranges apart | 7.4 vs 6.3: higher, ranges apart | 323 vs 589: lower, ranges apart | 20 vs 302: lower, ranges apart | yes | no | no |
| B32k | - | - | - | - | no | yes | no |

