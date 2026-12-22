# T23 client side: two VirtualBox VMs on one laptop, host-only network 192.168.56.0/24: not a physical network and not the namespace lab. Both VMs share the laptop's CPUs.

Every cell is the median of the runs, then the smallest and the largest value in
brackets. No run was removed; a run with an error is in `results.json` with its reason
and is not in a table.

## Throughput, iperf3 -t 10, Mbit/s

| Path | Direction | n | Mbit/s | Retransmits | CPU of the client, % of a core | Runs |
| :- | :- | :- | :- | :- | :- | :- |
| baseline | fwd | 5 | 4629.8 (4539.8 to 4773.5) | 33751 (32032 to 36335) | 0 (0 to 0) | 4577 4773 4638 4630 4540 |
| tunnel | fwd | 5 | 569.1 (395.0 to 572.7) | 513 (254 to 1035) | 83 (59 to 94) | 402 569 395 573 572 |
| baseline | rev | 5 | 4416.9 (4319.5 to 4591.7) | 31787 (31249 to 35192) | 0 (0 to 0) | 4320 4553 4592 4417 4407 |
| tunnel | rev | 5 | 482.0 (467.8 to 556.3) | 1290 (52 to 2728) | 98 (96 to 100) | 468 482 484 556 474 |

## Latency, ping -c 100 -i 0.2, milliseconds

| Series | Path | n | avg of a run | mdev of a run | Pooled median | Pooled 99 % | Got |
| :- | :- | :- | :- | :- | :- | :- | :- |
| idle | baseline | 5 | 0.503 (0.497 to 0.528) | 0.164 (0.158 to 0.172) | 0.514 | 0.868 | 500 of 500 |
| idle | tunnel | 5 | 1.552 (1.500 to 1.588) | 0.322 (0.285 to 0.405) | 1.530 | 2.370 | 500 of 500 |
| loaded | baseline | 5 | 0.361 (0.328 to 0.383) | 0.126 (0.102 to 0.218) | 0.341 | 0.719 | 200 of 200 |
| loaded | tunnel | 5 | 28.610 (11.267 to 34.189) | 7.967 (6.803 to 8.045) | 26.800 | 56.600 | 200 of 200 |

## Set-up time of the client, milliseconds

10 starts, from the start of the command (Python started directly as root,
no sudo) to the log line 'connected to': 117 (111 to 119); in order: 111 117 119 117 116 114 112 116 118 119.
The start of phase A took 113 ms (capture and key log running).
