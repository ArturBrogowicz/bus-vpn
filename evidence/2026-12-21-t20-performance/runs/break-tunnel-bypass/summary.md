# T20 performance, 2026-12-21T14:01:27+01:00

Namespace lab, one VM, 2 CPUs; client, server, LAN host and iperf3 share the same CPUs. These are lab figures and not network figures; the CPU table says how busy the programs were.

Commit 4b2c572, tree clean; performance.py is committed. DAMAGED ON PURPOSE (--break tunnel-bypass): the 'tunnel' runs go to the server's WAN address and never enter tun0 (R1). NOT EVIDENCE.

- kernel 6.12.122+deb13-amd64; Python 3.13.5; OpenSSL 3.5.10 1 Dec 2026; iperf 3.18 (cJSON 1.7.15); ping from iputils 20240905; TShark (Wireshark) 4.4.19; tcpdump version 4.99.5
- 2 CPUs (AMD Ryzen 7 7730U with Radeon Graphics), 4016004 kB memory, load average 0.02 at the start, tcp_congestion_control cubic
- 1 runs per point, iperf3 3 s, 10 pings, 10 pings under load, 2 client starts per kind, loss runs of 3 s

Every cell is the median of the repetitions, then the smallest and the largest value in brackets.
n is the number of runs in the cell.

## Throughput, iperf3 -t 3, Mbit/s

iperf3's received bits per second. Retransmits are those of the sending iperf3. The last column
lists every run, sorted, so that an outlier is visible.

| Path | Direction | n | Mbit/s | Retransmits | All runs, sorted |
| :- | :- | :- | :- | :- | :- |
| baseline | fwd | 1 | 39846.6 (39846.6 to 39846.6) | 0 (0 to 0) | 39847 |
| tunnel | fwd | 1 | 37761.8 (37761.8 to 37761.8) | 1114 (1114 to 1114) | 37762 |
| baseline | rev | 1 | 42610.9 (42610.9 to 42610.9) | 0 (0 to 0) | 42611 |
| tunnel | rev | 1 | 42114.2 (42114.2 to 42114.2) | 0 (0 to 0) | 42114 |

Tunnel / baseline, fwd: 0.95 (ratio of the medians)

Tunnel / baseline, rev: 0.99 (ratio of the medians)

### What the tunnel adds to the bytes

Tunnel runs only, from the kernel's counters. tun0 counts IP packets, so its bytes per payload
byte are the IP and TCP headers of the inner connection (MTU 1400). The outer connection to port
8443 carries those packets plus the 3-byte frame header and the TLS record header and tag. The
counters of eth0 are not used: on the veth links of the lab TCP sends aggregates of up to 64 KB,
which count their headers once.

| Direction | n | tun0 bytes per payload byte | Outer connection bytes per tun0 byte |
| :- | :- | :- | :- |
| fwd | 1 | 0.000 (0.000 to 0.000) | - |
| rev | 1 | 0.000 (0.000 to 0.000) | - |

## CPU time of the two busvpn programs during the throughput runs

utime + stime of the process (all threads, from /proc/<pid>/stat) over the window of the run, in
percent of one core. The VM column is all CPUs together, in cores (of 2): it includes iperf3 and
the kernel's network work, which a process does not show. Mbit/s per core is the throughput
divided by the share of a core that the busier of the two programs used: an extrapolation to a
full core, not a measured capacity (no program was at 100 %).

| Path | Direction | n | client % | server % | VM, cores | Mbit/s per core, extrapolated |
| :- | :- | :- | :- | :- | :- | :- |
| tunnel | fwd | 1 | 0 (0 to 0) | 0 (0 to 0) | 1.03 (1.03 to 1.03) | - |
| baseline | fwd | 1 | 0 (0 to 0) | 0 (0 to 0) | 1.02 (1.02 to 1.02) | (the programs are idle) |
| tunnel | rev | 1 | 0 (0 to 0) | 0 (0 to 0) | 1.04 (1.04 to 1.04) | - |
| baseline | rev | 1 | 0 (0 to 0) | 0 (0 to 0) | 1.02 (1.02 to 1.02) | (the programs are idle) |

## Reference: AES-256-GCM in OpenSSL alone, one core of this VM

`openssl speed -evp aes-256-gcm -seconds 1` runs the cipher that the handshake negotiates
(TLS_AES_256_GCM_SHA384, T19). It is not a measurement of the VPN: it says how fast OpenSSL alone
encrypts blocks of each size in this VM, to set next to the CPU table. A record of the tunnel
carries one packet of at most 1400 bytes, so the 1024-byte column is the nearest. openssl counts
kilobytes of 1000 bytes.

| Block, bytes | 16 | 64 | 256 | 1024 | 8192 | 16384 |
| :- | :- | :- | :- | :- | :- | :- |
| Mbit/s | 361 | 1381 | 5051 | 14766 | 35523 | 39379 |

At the median tunnel throughput of 37762 Mbit/s (the client sends), encrypting that many bits at
the 1024-byte speed takes 255.7 % of one core. The busier busvpn program used 0 % of a core in
those runs.

## Latency, ping -c 10 -i 0.2, milliseconds

avg and mdev (mean deviation) are ping's own summary of each run, then the median over the runs.
Pooled: the round trip of every reply of all runs together. Loaded: the ping runs next to an
iperf3 run on the same path, the client sending.

| Series | Path | n | avg of a run | mdev of a run | Pooled median | Pooled 99 % | Answered of sent |
| :- | :- | :- | :- | :- | :- | :- | :- |
| idle | baseline | 1 | 0.057 (0.057 to 0.057) | 0.010 (0.010 to 0.010) | 0.061 | 0.064 | 10 of 10 |
| idle | tunnel | 1 | 0.057 (0.057 to 0.057) | 0.009 (0.009 to 0.009) | 0.061 | 0.068 | 10 of 10 |
| loaded | baseline | 1 | 0.021 (0.021 to 0.021) | 0.000 (0.000 to 0.000) | 0.021 | 0.022 | 10 of 10 (0.0 % lost) |
| loaded | tunnel | 1 | 0.026 (0.026 to 0.026) | 0.010 (0.010 to 0.010) | 0.022 | 0.059 | 10 of 10 (0.0 % lost) |

The idle ping must be answered in full (check R4). The loaded ping is not required to be: while
iperf3 fills the tunnel, tun0 drops what does not fit (backpressure, by design), so requests lost
there are a result, and the last column gives their number. The check fails only if the ping tool
fails or gets no reply at all.

iperf3 next to the loaded ping, baseline: 41255.6 (41255.6 to 41255.6) Mbit/s, n = 1
iperf3 next to the loaded ping, tunnel: 40462.0 (40462.0 to 40462.0) Mbit/s, n = 1

## Set-up time of the client, milliseconds

From the start of the command (sudo, ip netns exec, Python and its imports, the TLS context) to
the line 'connected to'. The kind 'capture' also runs tcpdump on the client's eth0, which splits
the time: from the start to the SYN, then on the wire from the SYN to the ServerHello, to the
client's answer (certificate, CertificateVerify, Finished) and to the server's WELCOME (TCP and
the TLS 1.3 handshake with mutual authentication), and last from WELCOME to the line (the client
opens tun0, adds the route and starts to watch the routes).

| Kind | n | Start to 'connected' | Start to SYN | SYN to ServerHello | SYN to the client's answer | SYN to WELCOME | WELCOME to 'connected' | Start to 'connected', in the order of the runs |
| :- | :- | :- | :- | :- | :- | :- | :- | :- |
| plain | 2 | 106 (104 to 107) | - | - | - | - | - | 104 107 |
| capture | 2 | 108 (106 to 109) | 93.8 (92.8 to 94.9) | 3.1 (3.0 to 3.2) | 4.1 (3.9 to 4.2) | 5.0 (4.9 to 5.0) | 8.9 (8.7 to 9.1) | 109 106 |

## Packet loss on the WAN, iperf3 -t 3, the client sends

netem on the router: 10 ms delay and the loss in each direction, so a round trip is 20 ms plus the
lab's own. Inner retransmits are those of iperf3's own TCP connection, outer retransmits those of
the VPN's connection to port 8443 (tunnel only). Dropped is the share of the packets that each of
the two qdiscs threw away, c0 towards the client and s0 towards the server (check R3). The client
starts anew before every tunnel run. In the rows 'tunnel / baseline' the number is the ratio of
the medians and the text says whether the ranges of the two sets of runs overlap: if they do, a
ratio above 1 does not mean that the tunnel is faster.

| Loss | Path | n | Mbit/s | Share of the same path at 0 % | Inner retransmits | Outer retransmits | Dropped % c0 | Dropped % s0 |
| :- | :- | :- | :- | :- | :- | :- | :- | :- |
| 0 % | baseline | 1 | 578.0 (578.0 to 578.0) | 100 % | 0 (0 to 0) | - | 0.00 (0.00 to 0.00) | 0.00 (0.00 to 0.00) |
| 0 % | tunnel | 1 | 707.3 (707.3 to 707.3) | 100 % | 0 (0 to 0) | 0 (0 to 0) | 0.00 (0.00 to 0.00) | 0.00 (0.00 to 0.00) |
| 0 % | tunnel / baseline |  | 1.22, ranges apart |  |  |  |  |  |
| 0.5 % | baseline | 1 | 11.0 (11.0 to 11.0) | 2 % | 19 (19 to 19) | - | 0.66 (0.66 to 0.66) | 0.62 (0.62 to 0.62) |
| 0.5 % | tunnel | 1 | 12.5 (12.5 to 12.5) | 2 % | 27 (27 to 27) | 0 (0 to 0) | 0.17 (0.17 to 0.17) | 0.75 (0.75 to 0.75) |
| 0.5 % | tunnel / baseline |  | 1.13, ranges apart |  |  |  |  |  |
| 1 % | baseline | 1 | 15.6 (15.6 to 15.6) | 3 % | 29 (29 to 29) | - | 1.40 (1.40 to 1.40) | 0.69 (0.69 to 0.69) |
| 1 % | tunnel | 1 | 6.2 (6.2 to 6.2) | 1 % | 16 (16 to 16) | 0 (0 to 0) | 0.94 (0.94 to 0.94) | 0.96 (0.96 to 0.96) |
| 1 % | tunnel / baseline |  | 0.40, ranges apart |  |  |  |  |  |
| 2 % | baseline | 1 | 3.8 (3.8 to 3.8) | 1 % | 20 (20 to 20) | - | 3.05 (3.05 to 3.05) | 1.77 (1.77 to 1.77) |
| 2 % | tunnel | 1 | 6.9 (6.9 to 6.9) | 1 % | 30 (30 to 30) | 0 (0 to 0) | 1.73 (1.73 to 1.73) | 1.65 (1.65 to 1.65) |
| 2 % | tunnel / baseline |  | 1.82, ranges apart |  |  |  |  |  |

### What iperf3's own connection saw in the loss runs

From the JSON of iperf3, the sender's side of its TCP connection: the round trip that the kernel
measured (mean and largest of the run), the intervals of one second in which not one byte was
sent, and the time at which the receiver had the last byte (the test itself lasts 3 s; a later end
means that data was still on its way). The path itself takes 20 ms; the rest of a round trip is
time spent waiting somewhere on the way (queues, retransmissions of an outer connection). These
figures do not say where.

| Loss | Path | n | Mean round trip, ms | Largest round trip, ms | Seconds without data (of 3) | Receiver done at, s |
| :- | :- | :- | :- | :- | :- | :- |
| 0 % | baseline | 1 | 21 (21 to 21) | 22 (22 to 22) | 0 (0 to 0) | 3.0 (3.0 to 3.0) |
| 0 % | tunnel | 1 | 21 (21 to 21) | 22 (22 to 22) | 0 (0 to 0) | 3.0 (3.0 to 3.0) |
| 0.5 % | baseline | 1 | 21 (21 to 21) | 21 (21 to 21) | 0 (0 to 0) | 3.0 (3.0 to 3.0) |
| 0.5 % | tunnel | 1 | 25 (25 to 25) | 29 (29 to 29) | 0 (0 to 0) | 3.0 (3.0 to 3.0) |
| 1 % | baseline | 1 | 24 (24 to 24) | 30 (30 to 30) | 0 (0 to 0) | 3.0 (3.0 to 3.0) |
| 1 % | tunnel | 1 | 26 (26 to 26) | 36 (36 to 36) | 0 (0 to 0) | 3.0 (3.0 to 3.0) |
| 2 % | baseline | 1 | 23 (23 to 23) | 27 (27 to 27) | 0 (0 to 0) | 3.0 (3.0 to 3.0) |
| 2 % | tunnel | 1 | 24 (24 to 24) | 28 (28 to 28) | 0 (0 to 0) | 3.0 (3.0 to 3.0) |

Control with the offloading of the devices left on (baseline, setting 1 %, n = 1): 39.6 (39.6 to
39.6) Mbit/s, netem dropped 0.16 (0.16 to 0.16) % of the packets.

