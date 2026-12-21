# T20 performance, 2026-12-21T13:19:02+01:00

Namespace lab, one VM, 2 CPUs; client, server, LAN host and iperf3 share the same CPUs. These are lab figures and not network figures; the CPU table says how busy the programs were.

Commit 30239f3, tree clean; performance.py is committed. Full run.

- kernel 6.12.122+deb13-amd64; Python 3.13.5; OpenSSL 3.5.10 1 Dec 2026; iperf 3.18 (cJSON 1.7.15); ping from iputils 20240905; TShark (Wireshark) 4.4.19; tcpdump version 4.99.5
- 2 CPUs (AMD Ryzen 7 7730U with Radeon Graphics), 4016004 kB memory, load average 0.30 at the start, tcp_congestion_control cubic
- 5 runs per point, iperf3 10 s, 100 pings, 40 pings under load, 10 client starts per kind, loss runs of 40 s

Every cell is the median of the repetitions, then the smallest and the largest value in brackets.
n is the number of runs in the cell.

## Throughput, iperf3 -t 10, Mbit/s

iperf3's received bits per second. Retransmits are those of the sending iperf3. The last column
lists every run, sorted, so that an outlier is visible.

| Path | Direction | n | Mbit/s | Retransmits | All runs, sorted |
| :- | :- | :- | :- | :- | :- |
| baseline | fwd | 5 | 38839.1 (36059.2 to 40824.0) | 90 (0 to 373) | 36059 37454 38839 39853 40824 |
| tunnel | fwd | 5 | 563.5 (534.9 to 582.8) | 46 (32 to 77) | 535 545 564 570 583 |
| baseline | rev | 5 | 39381.6 (38983.4 to 41132.8) | 225 (0 to 787) | 38983 39191 39382 40551 41133 |
| tunnel | rev | 5 | 624.8 (607.7 to 632.8) | 53 (39 to 119) | 608 615 625 630 633 |

Tunnel / baseline, fwd: 0.01 (ratio of the medians)

Tunnel / baseline, rev: 0.02 (ratio of the medians)

### What the tunnel adds to the bytes

Tunnel runs only, from the kernel's counters. tun0 counts IP packets, so its bytes per payload
byte are the IP and TCP headers of the inner connection (MTU 1400). The outer connection to port
8443 carries those packets plus the 3-byte frame header and the TLS record header and tag. The
counters of eth0 are not used: on the veth links of the lab TCP sends aggregates of up to 64 KB,
which count their headers once.

| Direction | n | tun0 bytes per payload byte | Outer connection bytes per tun0 byte |
| :- | :- | :- | :- |
| fwd | 5 | 1.040 (1.039 to 1.040) | 1.0036 (1.0036 to 1.0036) |
| rev | 5 | 1.039 (1.039 to 1.041) | 1.0036 (1.0036 to 1.0036) |

## CPU time of the two busvpn programs during the throughput runs

utime + stime of the process (all threads, from /proc/<pid>/stat) over the window of the run, in
percent of one core. The VM column is all CPUs together, in cores (of 2): it includes iperf3 and
the kernel's network work, which a process does not show. Mbit/s per core is the throughput
divided by the share of a core that the busier of the two programs used: an extrapolation to a
full core, not a measured capacity (no program was at 100 %).

| Path | Direction | n | client % | server % | VM, cores | Mbit/s per core, extrapolated |
| :- | :- | :- | :- | :- | :- | :- |
| tunnel | fwd | 5 | 62 (61 to 62) | 83 (83 to 84) | 1.48 (1.44 to 1.49) | 680 (647 to 696) |
| baseline | fwd | 5 | 0 (0 to 0) | 0 (0 to 0) | 1.05 (1.01 to 1.07) | (the programs are idle) |
| tunnel | rev | 5 | 78 (78 to 78) | 74 (73 to 75) | 1.56 (1.53 to 1.58) | 803 (781 to 815) |
| baseline | rev | 5 | 0 (0 to 0) | 0 (0 to 0) | 1.06 (1.04 to 1.12) | (the programs are idle) |

## Reference: AES-256-GCM in OpenSSL alone, one core of this VM

`openssl speed -evp aes-256-gcm -seconds 3` runs the cipher that the handshake negotiates
(TLS_AES_256_GCM_SHA384, T19). It is not a measurement of the VPN: it says how fast OpenSSL alone
encrypts blocks of each size in this VM, to set next to the CPU table. A record of the tunnel
carries one packet of at most 1400 bytes, so the 1024-byte column is the nearest. openssl counts
kilobytes of 1000 bytes.

| Block, bytes | 16 | 64 | 256 | 1024 | 8192 | 16384 |
| :- | :- | :- | :- | :- | :- | :- |
| Mbit/s | 359 | 1371 | 4989 | 14609 | 34967 | 38905 |

At the median tunnel throughput of 564 Mbit/s (the client sends), encrypting that many bits at the
1024-byte speed takes 3.9 % of one core. The busier busvpn program used 83 % of a core in those
runs.

## Latency, ping -c 100 -i 0.2, milliseconds

avg and mdev (mean deviation) are ping's own summary of each run, then the median over the runs.
Pooled: the round trip of every reply of all runs together. Loaded: the ping runs next to an
iperf3 run on the same path, the client sending.

| Series | Path | n | avg of a run | mdev of a run | Pooled median | Pooled 99 % | Answered of sent |
| :- | :- | :- | :- | :- | :- | :- | :- |
| idle | baseline | 5 | 0.061 (0.060 to 0.062) | 0.006 (0.005 to 0.011) | 0.062 | 0.080 | 500 of 500 |
| idle | tunnel | 5 | 0.832 (0.818 to 0.846) | 0.083 (0.076 to 0.088) | 0.844 | 1.010 | 500 of 500 |
| loaded | baseline | 5 | 0.021 (0.020 to 0.024) | 0.004 (0.001 to 0.011) | 0.021 | 0.046 | 200 of 200 (0.0 % lost) |
| loaded | tunnel | 5 | 6.559 (6.285 to 7.085) | 2.701 (2.518 to 2.812) | 6.625 | 12.200 | 200 of 200 (0.0 % lost) |

The idle ping must be answered in full (check R4). The loaded ping is not required to be: while
iperf3 fills the tunnel, tun0 drops what does not fit (backpressure, by design), so requests lost
there are a result, and the last column gives their number. The check fails only if the ping tool
fails or gets no reply at all.

iperf3 next to the loaded ping, baseline: 39662.8 (38224.5 to 41482.0) Mbit/s, n = 5
iperf3 next to the loaded ping, tunnel: 550.5 (535.4 to 583.4) Mbit/s, n = 5

## Set-up time of the client, milliseconds

From the start of the command (sudo, ip netns exec, Python and its imports, the TLS context) to
the line 'connected to'. The kind 'capture' also runs tcpdump on the client's eth0, which splits
the time: from the start to the SYN, then on the wire from the SYN to the ServerHello, to the
client's answer (certificate, CertificateVerify, Finished) and to the server's WELCOME (TCP and
the TLS 1.3 handshake with mutual authentication), and last from WELCOME to the line (the client
opens tun0, adds the route and starts to watch the routes).

| Kind | n | Start to 'connected' | Start to SYN | SYN to ServerHello | SYN to the client's answer | SYN to WELCOME | WELCOME to 'connected' | Start to 'connected', in the order of the runs |
| :- | :- | :- | :- | :- | :- | :- | :- | :- |
| plain | 10 | 106 (104 to 115) | - | - | - | - | - | 112 115 105 104 106 105 106 108 105 105 |
| capture | 10 | 107 (104 to 109) | 94.2 (91.6 to 96.4) | 1.9 (1.7 to 3.3) | 2.8 (2.5 to 4.1) | 3.6 (3.4 to 5.1) | 8.5 (7.4 to 9.7) | 109 104 107 106 106 105 108 109 108 105 |

## Packet loss on the WAN, iperf3 -t 40, the client sends

netem on the router: 10 ms delay and the loss in each direction, so a round trip is 20 ms plus the
lab's own. Inner retransmits are those of iperf3's own TCP connection, outer retransmits those of
the VPN's connection to port 8443 (tunnel only). Dropped is the share of the packets that each of
the two qdiscs threw away, c0 towards the client and s0 towards the server (check R3). The client
starts anew before every tunnel run. In the rows 'tunnel / baseline' the number is the ratio of
the medians and the text says whether the ranges of the two sets of runs overlap: if they do, a
ratio above 1 does not mean that the tunnel is faster.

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

### What iperf3's own connection saw in the loss runs

From the JSON of iperf3, the sender's side of its TCP connection: the round trip that the kernel
measured (mean and largest of the run), the intervals of one second in which not one byte was
sent, and the time at which the receiver had the last byte (the test itself lasts 40 s; a later
end means that data was still on its way). The path itself takes 20 ms; the rest of a round trip
is time spent waiting somewhere on the way (queues, retransmissions of an outer connection). These
figures do not say where.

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

Control with the offloading of the devices left on (baseline, setting 1 %, n = 5): 9.0 (7.4 to
16.3) Mbit/s, netem dropped 0.54 (0.30 to 0.61) % of the packets.

