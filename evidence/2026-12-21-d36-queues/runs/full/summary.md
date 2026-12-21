# D36: queues in front of the WAN, 2026-12-21T16:38:30+01:00

Namespace lab, one VM, 2 CPUs; client, server, LAN host and iperf3 share the same CPUs. These are lab figures and not network figures.

Commit 66b074a, tree clean; the evidence directory has uncommitted files. Full run.

- kernel 6.12.122+deb13-amd64; Python 3.13.5; iperf 3.18 (cJSON 1.7.15); ss utility, iproute2-6.15.0
- 2 CPUs (AMD Ryzen 7 7730U with Radeon Graphics), 4016004 kB memory, load average 0.34 at the start, tcp_congestion_control cubic
- plan: plain 5 runs of 10 s; loss 1 % 5 runs and 0 % 3 runs of 40 s; baseline 3 runs; sampled round yes; configurations 0, A64, B32k, A64+B32k, A256+B32k, L5000

Every cell is the median of the runs with the smallest and the largest value in brackets. n is the number of runs that count (no error, no failed check). Runs of the sampled round are not in these tables (they are in the last table).

## 1 % loss each way, 10 ms each way, 40 s, tunnel, client sends

| Config | n | Mbit/s | Inner mean RTT, ms | Inner largest RTT, ms | s without data (of 40) | Inner retrans. | Outer retrans. | tx_dropped client | Dropped % c0 | Dropped % s0 | CPU client % | CPU server % |
| :- | :- | :- | :- | :- | :- | :- | :- | :- | :- | :- | :- | :- |
| 0 | 5 | 5.6 (4.9 to 5.7) | 1053 (816 to 1251) | 1900 (1649 to 2167) | 17 (15 to 19) | 375 (267 to 518) | 231 (211 to 249) | 397 (267 to 518) | 1.04 (0.85 to 1.38) | 1.06 (0.98 to 1.24) | 2 (2 to 3) | 3 (3 to 3) |
| A64 | 5 | 5.5 (5.2 to 5.7) | 479 (362 to 523) | 774 (690 to 1067) | 9 (5 to 13) | 94 (62 to 290) | 222 (214 to 237) | 94 (62 to 290) | 1.16 (1.11 to 1.20) | 1.11 (0.99 to 1.13) | 2 (2 to 2) | 3 (3 to 3) |
| B32k | 5 | 5.5 (5.4 to 5.8) | 869 (826 to 909) | 1593 (1469 to 1800) | 16 (14 to 16) | 284 (214 to 289) | 218 (205 to 228) | 284 (233 to 312) | 1.19 (0.97 to 1.23) | 1.04 (0.93 to 1.09) | 2 (2 to 3) | 3 (3 to 4) |
| A64+B32k | 5 | 5.9 (5.7 to 6.4) | 263 (235 to 275) | 440 (406 to 681) | 1 (0 to 1) | 95 (35 to 194) | 210 (199 to 219) | 95 (35 to 194) | 1.12 (0.88 to 1.17) | 0.95 (0.84 to 1.03) | 3 (2 to 3) | 3 (3 to 4) |
| A256+B32k | 5 | 5.5 (5.0 to 5.9) | 569 (541 to 646) | 974 (930 to 1135) | 13 (13 to 17) | 89 (50 to 115) | 217 (212 to 240) | 100 (50 to 146) | 0.91 (0.85 to 1.05) | 1.03 (1.01 to 1.13) | 2 (2 to 3) | 3 (3 to 3) |
| L5000 | 5 | 5.8 (5.4 to 6.1) | 2384 (2288 to 2469) | 5073 (4650 to 5318) | 16 (15 to 18) | 0 (0 to 0) | 225 (221 to 244) | 0 (0 to 0) | 0.97 (0.91 to 1.17) | 0.94 (0.92 to 1.05) | 2 (2 to 3) | 3 (3 to 4) |

## 0 % loss, 10 ms each way, 40 s, tunnel, client sends

| Config | n | Mbit/s | Inner mean RTT, ms | Inner largest RTT, ms | s without data (of 40) | Inner retrans. | Outer retrans. | tx_dropped client | Dropped % c0 | Dropped % s0 | CPU client % | CPU server % |
| :- | :- | :- | :- | :- | :- | :- | :- | :- | :- | :- | :- | :- |
| 0 | 3 | 316.5 (310.2 to 318.1) | 25 (24 to 25) | 29 (28 to 33) | 0 (0 to 0) | 2074 (1803 to 2701) | 2 (1 to 3) | 2074 (1803 to 2701) | 0.00 (0.00 to 0.00) | 0.00 (0.00 to 0.00) | 50 (49 to 51) | 53 (52 to 53) |
| A64 | 3 | 18.8 (17.8 to 18.9) | 24 (24 to 26) | 31 (29 to 109) | 0 (0 to 0) | 240 (208 to 294) | 3 (3 to 12) | 240 (208 to 294) | 0.00 (0.00 to 0.00) | 0.00 (0.00 to 0.00) | 5 (5 to 5) | 5 (5 to 5) |
| B32k | 3 | 293.6 (215.1 to 321.0) | 25 (24 to 26) | 33 (28 to 35) | 0 (0 to 0) | 561 (430 to 943) | 1 (1 to 5) | 561 (430 to 943) | 0.00 (0.00 to 0.00) | 0.00 (0.00 to 0.00) | 46 (33 to 51) | 48 (35 to 53) |
| A64+B32k | 3 | 19.1 (18.4 to 19.2) | 24 (23 to 24) | 26 (26 to 33) | 0 (0 to 0) | 175 (117 to 218) | 5 (1 to 8) | 175 (117 to 218) | 0.00 (0.00 to 0.00) | 0.00 (0.00 to 0.00) | 5 (5 to 5) | 5 (5 to 5) |
| A256+B32k | 3 | 85.5 (81.2 to 86.0) | 26 (26 to 26) | 31 (30 to 33) | 0 (0 to 0) | 236 (58 to 248) | 6 (3 to 15) | 236 (58 to 248) | 0.00 (0.00 to 0.00) | 0.00 (0.00 to 0.00) | 15 (15 to 16) | 17 (16 to 17) |
| L5000 | 3 | 492.2 (488.1 to 493.5) | 51 (49 to 51) | 63 (61 to 65) | 0 (0 to 0) | 0 (0 to 0) | 0 (0 to 3) | 0 (0 to 0) | 0.00 (0.00 to 0.00) | 0.00 (0.00 to 0.00) | 77 (76 to 78) | 78 (76 to 79) |

## No netem, iperf3 10 s, tunnel, client sends (the throughput series of T20)

| Config | n | Mbit/s | All runs, sorted | Inner retrans. | tx_dropped client | CPU client % | CPU server % |
| :- | :- | :- | :- | :- | :- | :- | :- |
| 0 | 5 | 532.0 (492.0 to 572.5) | 492 513 532 551 572 | 103 (82 to 225) | 103 (82 to 225) | 62 (61 to 63) | 83 (81 to 84) |
| A64 | 5 | 318.9 (310.4 to 330.6) | 310 314 319 320 331 | 3371 (3015 to 3991) | 3371 (3015 to 3991) | 45 (45 to 46) | 59 (59 to 60) |
| B32k | 5 | 544.2 (511.1 to 588.1) | 511 544 544 549 588 | 71 (46 to 88) | 71 (46 to 88) | 62 (61 to 64) | 83 (82 to 84) |
| A64+B32k | 5 | 319.4 (314.1 to 325.4) | 314 319 319 324 325 | 3493 (3061 to 4074) | 3504 (3061 to 4074) | 45 (45 to 45) | 60 (59 to 60) |
| A256+B32k | 5 | 487.3 (465.0 to 492.6) | 465 483 487 492 493 | 77 (35 to 333) | 77 (35 to 333) | 56 (55 to 57) | 76 (75 to 76) |
| L5000 | 5 | 584.6 (502.0 to 602.4) | 502 579 585 597 602 | 0 (0 to 0) | 0 (0 to 0) | 65 (64 to 66) | 94 (91 to 94) |

## Baseline (no tunnel), 1 % loss, 10 ms each way, 40 s

| n | Mbit/s | Mean RTT, ms | Largest RTT, ms | s without data | Retrans. | Dropped % c0 | Dropped % s0 |
| :- | :- | :- | :- | :- | :- | :- | :- |
| 3 | 6.2 (5.7 to 6.4) | 22 (22 to 24) | 31 (28 to 50) | 0 (0 to 0) | 194 (192 to 202) | 0.82 (0.81 to 1.05) | 0.94 (0.85 to 0.97) |

## Where the data waits: the sampled runs (1 % loss, 40 s, one run per configuration)

| Config | Run | Mbit/s | Send queue median / largest, kB | Not sent median / largest, kB | Send buffer largest, kB | Segments in flight, largest | cwnd median | Outer RTT median / largest, ms | Server Recv-Q median / largest, kB | tun0 tx_dropped | Inner retrans. | Inner mean RTT, ms | s without data |
| :- | :- | :- | :- | :- | :- | :- | :- | :- | :- | :- | :- | :- | :- |
| 0 | 1 | 5.9 | 385 / 390 | 365 / 376 | 644 | 38 | 11 | 21 / 35 | 0 / 17 | 388 | 388 | 1145 | 16 |
| A64 | 1 | 6.1 | 424 / 425 | 403 / 416 | 705 | 31 | 12 | 21 / 25 | 0 / 14 | 244 | 244 | 584 | 14 |
| B32k | 1 | 5.9 | 49 / 84 | 33 / 33 | 1201 | 46 | 10 | 21 / 24 | 0 / 0 | 236 | 236 | 800 | 14 |
| A64+B32k | 1 | 5.8 | 51 / 118 | 33 / 34 | 722 | 70 | 12 | 21 / 42 | 0 / 3 | 183 | 183 | 260 | 1 |
| A256+B32k | 1 | 5.5 | 49 / 71 | 33 / 34 | 313 | 30 | 10 | 21 / 24 | 0 / 0 | 145 | 145 | 614 | 14 |
| L5000 | 1 | 5.7 | 225 / 232 | 203 / 215 | 374 | 45 | 11 | 21 / 27 | 0 / 0 | 0 | 0 | 2586 | 16 |

## Inner round trip by phase of the 1 % runs, mean of each run's seconds, ms

| Config | n | Seconds 0 to 10 | Seconds 10 to 40 |
| :- | :- | :- | :- |
| 0 | 5 | 345 (290 to 603) | 1215 (991 to 1466) |
| A64 | 5 | 278 (188 to 301) | 556 (388 to 605) |
| B32k | 5 | 368 (276 to 415) | 1036 (965 to 1097) |
| A64+B32k | 5 | 199 (138 to 280) | 273 (267 to 296) |
| A256+B32k | 5 | 354 (277 to 641) | 639 (628 to 648) |
| L5000 | 5 | 375 (348 to 721) | 3051 (2914 to 3161) |

## Knobs read back from the kernel (every run, before and after)

| Config | Runs | txqueuelen of tun0 seen (client, server) | TCP_NOTSENT_LOWAT seen (client, server) |
| :- | :- | :- | :- |
| 0 (control, the defaults) | 17 | 500 | 0 |
| A64 (A: tun queue of 64 packets) | 14 | 64, 500 | 0 |
| B32k (B: not-sent limit of 32 KiB) | 14 | 500 | 32768 |
| A64+B32k (A and B together) | 14 | 64, 500 | 32768 |
| A256+B32k (A and B together, longer queue) | 14 | 256, 500 | 32768 |
| L5000 (negative control, a long tun queue of 5000 packets) | 14 | 500, 5000 | 0 |

## D36, per configuration against the control (0)

Criterion: the inner round trip under loss falls clearly (the ranges are apart and lower) and the throughput without loss does not fall (the ranges overlap or it is higher). Both throughput series without loss are judged: no netem, and 0 % loss with 10 ms each way.

| Config | Inner mean RTT at 1 %, ms | Mbit/s at 1 % | Mbit/s, no netem | Mbit/s, 0 % loss | RTT falls clearly | Throughput without loss holds | Meets D36 |
| :- | :- | :- | :- | :- | :- | :- | :- |
| A64 | 479 vs 1053: lower, ranges apart | 5.5 vs 5.6: ranges overlap | 319 vs 532: lower, ranges apart | 19 vs 316: lower, ranges apart | yes | no | no |
| B32k | 869 vs 1053: ranges overlap | 5.5 vs 5.6: ranges overlap | 544 vs 532: ranges overlap | 294 vs 316: ranges overlap | no | yes | no |
| A64+B32k | 263 vs 1053: lower, ranges apart | 5.9 vs 5.6: ranges overlap | 319 vs 532: lower, ranges apart | 19 vs 316: lower, ranges apart | yes | no | no |
| A256+B32k | 569 vs 1053: lower, ranges apart | 5.5 vs 5.6: ranges overlap | 487 vs 532: ranges overlap | 85 vs 316: lower, ranges apart | yes | no | no |
| L5000 | 2384 vs 1053: higher, ranges apart | 5.8 vs 5.6: ranges overlap | 585 vs 532: ranges overlap | 492 vs 316: higher, ranges apart | no | yes | no |

