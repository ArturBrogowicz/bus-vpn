# T23 client side: two VirtualBox VMs on one laptop, host-only network 192.168.56.0/24: not a physical network and not the namespace lab. Both VMs share the laptop's CPUs.

Every cell is the median of the runs, then the smallest and the largest value in
brackets. No run was removed; a run with an error is in `results.json` with its reason
and is not in a table.

## Throughput, iperf3 -t 10, Mbit/s

| Path | Direction | n | Mbit/s | Retransmits | CPU of the client, % of a core | Runs |
| :- | :- | :- | :- | :- | :- | :- |
| baseline | fwd | 5 | 5004.2 (3787.2 to 5103.1) | 31861 (27663 to 34067) | 0 (0 to 0) | 4973 3787 5096 5103 5004 |
| tunnel | fwd | 5 | 594.5 (504.9 to 617.3) | 1295 (178 to 1895) | 79 (73 to 83) | 617 594 595 505 553 |
| baseline | rev | 5 | 4801.3 (4587.3 to 5298.0) | 32501 (31335 to 33562) | 0 (0 to 0) | 5298 5037 4801 4587 4708 |
| tunnel | rev | 5 | 536.0 (504.3 to 570.5) | 2101 (25 to 2485) | 99 (99 to 100) | 570 506 536 537 504 |

## Latency, ping -c 100 -i 0.2, milliseconds

| Series | Path | n | avg of a run | mdev of a run | Pooled median | Pooled 99 % | Got |
| :- | :- | :- | :- | :- | :- | :- | :- |
| idle | baseline | 5 | 0.313 (0.308 to 0.327) | 0.051 (0.036 to 0.062) | 0.315 | 0.486 | 500 of 500 |
| idle | tunnel | 5 | 1.166 (1.148 to 1.181) | 0.109 (0.104 to 0.154) | 1.170 | 1.560 | 500 of 500 |
| loaded | baseline | 5 | 0.285 (0.263 to 0.353) | 0.118 (0.100 to 0.168) | 0.268 | 0.754 | 200 of 200 |
| loaded | tunnel | 5 | 14.636 (12.630 to 20.010) | 6.233 (2.287 to 8.806) | 14.400 | 45.200 | 198 of 200 |

## Set-up time of the client, milliseconds

10 starts, from the start of the command (Python started directly as root,
no sudo) to the log line 'connected to': 91 (86 to 99); in order: 90 95 99 99 88 90 91 91 99 86.
The start of phase A took 90 ms (capture and key log running).
