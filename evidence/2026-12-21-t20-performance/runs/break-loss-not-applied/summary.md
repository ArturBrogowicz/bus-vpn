# T20 performance, 2026-12-21T14:04:20+01:00

Namespace lab, one VM, 2 CPUs; client, server, LAN host and iperf3 share the same CPUs. These are lab figures and not network figures; the CPU table says how busy the programs were.

Commit 4b2c572, tree clean; performance.py is committed. DAMAGED ON PURPOSE (--break loss-not-applied): netem is set up without the loss, but the script says there is some (R3). NOT EVIDENCE.

- kernel 6.12.122+deb13-amd64; Python 3.13.5; OpenSSL 3.5.10 1 Dec 2026; iperf 3.18 (cJSON 1.7.15); ping from iputils 20240905; TShark (Wireshark) 4.4.19; tcpdump version 4.99.5
- 2 CPUs (AMD Ryzen 7 7730U with Radeon Graphics), 4016004 kB memory, load average 0.33 at the start, tcp_congestion_control cubic
- 1 runs per point, iperf3 3 s, 10 pings, 10 pings under load, 2 client starts per kind, loss runs of 3 s

Every cell is the median of the repetitions, then the smallest and the largest value in brackets.
n is the number of runs in the cell.

## Throughput, iperf3 -t 3, Mbit/s

iperf3's received bits per second. Retransmits are those of the sending iperf3. The last column
lists every run, sorted, so that an outlier is visible.

| Path | Direction | n | Mbit/s | Retransmits | All runs, sorted |
| :- | :- | :- | :- | :- | :- |
| baseline | fwd | 1 | 40046.3 (40046.3 to 40046.3) | 0 (0 to 0) | 40046 |
| tunnel | fwd | 1 | 572.2 (572.2 to 572.2) | 61 (61 to 61) | 572 |
| baseline | rev | 1 | 42464.4 (42464.4 to 42464.4) | 0 (0 to 0) | 42464 |
| tunnel | rev | 1 | 640.2 (640.2 to 640.2) | 45 (45 to 45) | 640 |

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
| fwd | 1 | 1.042 (1.042 to 1.042) | 1.0036 (1.0036 to 1.0036) |
| rev | 1 | 1.042 (1.042 to 1.042) | 1.0036 (1.0036 to 1.0036) |

## CPU time of the two busvpn programs during the throughput runs

utime + stime of the process (all threads, from /proc/<pid>/stat) over the window of the run, in
percent of one core. The VM column is all CPUs together, in cores (of 2): it includes iperf3 and
the kernel's network work, which a process does not show. Mbit/s per core is the throughput
divided by the share of a core that the busier of the two programs used: an extrapolation to a
full core, not a measured capacity (no program was at 100 %).

| Path | Direction | n | client % | server % | VM, cores | Mbit/s per core, extrapolated |
| :- | :- | :- | :- | :- | :- | :- |
| tunnel | fwd | 1 | 61 (61 to 61) | 82 (82 to 82) | 1.44 (1.44 to 1.44) | 701 (701 to 701) |
| baseline | fwd | 1 | 0 (0 to 0) | 0 (0 to 0) | 1.09 (1.09 to 1.09) | (the programs are idle) |
| tunnel | rev | 1 | 77 (77 to 77) | 73 (73 to 73) | 1.54 (1.54 to 1.54) | 830 (830 to 830) |
| baseline | rev | 1 | 0 (0 to 0) | 0 (0 to 0) | 1.07 (1.07 to 1.07) | (the programs are idle) |

## Reference: AES-256-GCM in OpenSSL alone, one core of this VM

`openssl speed -evp aes-256-gcm -seconds 1` runs the cipher that the handshake negotiates
(TLS_AES_256_GCM_SHA384, T19). It is not a measurement of the VPN: it says how fast OpenSSL alone
encrypts blocks of each size in this VM, to set next to the CPU table. A record of the tunnel
carries one packet of at most 1400 bytes, so the 1024-byte column is the nearest. openssl counts
kilobytes of 1000 bytes.

| Block, bytes | 16 | 64 | 256 | 1024 | 8192 | 16384 |
| :- | :- | :- | :- | :- | :- | :- |
| Mbit/s | 358 | 1370 | 5002 | 14621 | 35069 | 38701 |

At the median tunnel throughput of 572 Mbit/s (the client sends), encrypting that many bits at the
1024-byte speed takes 3.9 % of one core. The busier busvpn program used 82 % of a core in those
runs.

## Latency, ping -c 10 -i 0.2, milliseconds

avg and mdev (mean deviation) are ping's own summary of each run, then the median over the runs.
Pooled: the round trip of every reply of all runs together. Loaded: the ping runs next to an
iperf3 run on the same path, the client sending.

| Series | Path | n | avg of a run | mdev of a run | Pooled median | Pooled 99 % | Answered of sent |
| :- | :- | :- | :- | :- | :- | :- | :- |
| idle | baseline | 1 | 0.060 (0.060 to 0.060) | 0.008 (0.008 to 0.008) | 0.062 | 0.068 | 10 of 10 |
| idle | tunnel | 1 | 0.788 (0.788 to 0.788) | 0.115 (0.115 to 0.115) | 0.829 | 0.961 | 10 of 10 |
| loaded | baseline | 1 | 0.024 (0.024 to 0.024) | 0.009 (0.009 to 0.009) | 0.022 | 0.053 | 10 of 10 (0.0 % lost) |
| loaded | tunnel | 1 | 5.490 (5.490 to 5.490) | 3.467 (3.467 to 3.467) | 5.310 | 12.600 | 10 of 10 (0.0 % lost) |

The idle ping must be answered in full (check R4). The loaded ping is not required to be: while
iperf3 fills the tunnel, tun0 drops what does not fit (backpressure, by design), so requests lost
there are a result, and the last column gives their number. The check fails only if the ping tool
fails or gets no reply at all.

iperf3 next to the loaded ping, baseline: 40774.4 (40774.4 to 40774.4) Mbit/s, n = 1
iperf3 next to the loaded ping, tunnel: 576.9 (576.9 to 576.9) Mbit/s, n = 1

## Set-up time of the client, milliseconds

From the start of the command (sudo, ip netns exec, Python and its imports, the TLS context) to
the line 'connected to'. The kind 'capture' also runs tcpdump on the client's eth0, which splits
the time: from the start to the SYN, then on the wire from the SYN to the ServerHello, to the
client's answer (certificate, CertificateVerify, Finished) and to the server's WELCOME (TCP and
the TLS 1.3 handshake with mutual authentication), and last from WELCOME to the line (the client
opens tun0, adds the route and starts to watch the routes).

| Kind | n | Start to 'connected' | Start to SYN | SYN to ServerHello | SYN to the client's answer | SYN to WELCOME | WELCOME to 'connected' | Start to 'connected', in the order of the runs |
| :- | :- | :- | :- | :- | :- | :- | :- | :- |
| plain | 2 | 106 (105 to 108) | - | - | - | - | - | 108 105 |
| capture | 2 | 106 (106 to 106) | 93.7 (93.4 to 93.9) | 2.4 (1.9 to 2.9) | 3.3 (2.9 to 3.8) | 4.2 (3.6 to 4.7) | 8.3 (8.0 to 8.6) | 106 106 |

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
| 0 % | baseline | 1 | 709.4 (709.4 to 709.4) | 100 % | 1 (1 to 1) | - | 0.00 (0.00 to 0.00) | 0.00 (0.00 to 0.00) |
| 0 % | tunnel | 1 | 376.9 (376.9 to 376.9) | 100 % | 246 (246 to 246) | 0 (0 to 0) | 0.00 (0.00 to 0.00) | 0.00 (0.00 to 0.00) |
| 0 % | tunnel / baseline |  | 0.53, ranges apart |  |  |  |  |  |
| 0.5 % | baseline | 1 | 636.9 (636.9 to 636.9) | 90 % | 3 (3 to 3) | - | 0.00 (0.00 to 0.00) | 0.00 (0.00 to 0.00) |
| 0.5 % | tunnel | 1 | 206.8 (206.8 to 206.8) | 55 % | 188 (188 to 188) | 0 (0 to 0) | 0.00 (0.00 to 0.00) | 0.00 (0.00 to 0.00) |
| 0.5 % | tunnel / baseline |  | 0.32, ranges apart |  |  |  |  |  |
| 1 % | baseline | 1 | 661.8 (661.8 to 661.8) | 93 % | 2 (2 to 2) | - | 0.00 (0.00 to 0.00) | 0.00 (0.00 to 0.00) |
| 1 % | tunnel | 1 | 267.9 (267.9 to 267.9) | 71 % | 376 (376 to 376) | 0 (0 to 0) | 0.00 (0.00 to 0.00) | 0.00 (0.00 to 0.00) |
| 1 % | tunnel / baseline |  | 0.40, ranges apart |  |  |  |  |  |
| 2 % | baseline | 1 | 438.4 (438.4 to 438.4) | 62 % | 1 (1 to 1) | - | 0.00 (0.00 to 0.00) | 0.00 (0.00 to 0.00) |
| 2 % | tunnel | 1 | 254.9 (254.9 to 254.9) | 68 % | 75 (75 to 75) | 0 (0 to 0) | 0.00 (0.00 to 0.00) | 0.00 (0.00 to 0.00) |
| 2 % | tunnel / baseline |  | 0.58, ranges apart |  |  |  |  |  |

### What iperf3's own connection saw in the loss runs

From the JSON of iperf3, the sender's side of its TCP connection: the round trip that the kernel
measured (mean and largest of the run), the intervals of one second in which not one byte was
sent, and the time at which the receiver had the last byte (the test itself lasts 3 s; a later end
means that data was still on its way). The path itself takes 20 ms; the rest of a round trip is
time spent waiting somewhere on the way (queues, retransmissions of an outer connection). These
figures do not say where.

| Loss | Path | n | Mean round trip, ms | Largest round trip, ms | Seconds without data (of 3) | Receiver done at, s |
| :- | :- | :- | :- | :- | :- | :- |
| 0 % | baseline | 1 | 25 (25 to 25) | 33 (33 to 33) | 0 (0 to 0) | 3.0 (3.0 to 3.0) |
| 0 % | tunnel | 1 | 29 (29 to 29) | 33 (33 to 33) | 0 (0 to 0) | 3.0 (3.0 to 3.0) |
| 0.5 % | baseline | 1 | 25 (25 to 25) | 34 (34 to 34) | 0 (0 to 0) | 3.0 (3.0 to 3.0) |
| 0.5 % | tunnel | 1 | 24 (24 to 24) | 26 (26 to 26) | 0 (0 to 0) | 3.0 (3.0 to 3.0) |
| 1 % | baseline | 1 | 22 (22 to 22) | 22 (22 to 22) | 0 (0 to 0) | 3.1 (3.1 to 3.1) |
| 1 % | tunnel | 1 | 28 (28 to 28) | 30 (30 to 30) | 0 (0 to 0) | 3.0 (3.0 to 3.0) |
| 2 % | baseline | 1 | 22 (22 to 22) | 23 (23 to 23) | 0 (0 to 0) | 3.0 (3.0 to 3.0) |
| 2 % | tunnel | 1 | 25 (25 to 25) | 30 (30 to 30) | 0 (0 to 0) | 3.0 (3.0 to 3.0) |

Control with the offloading of the devices left on (baseline, setting 1 %, n = 1): 1196.5 (1196.5
to 1196.5) Mbit/s, netem dropped 0.00 (0.00 to 0.00) % of the packets.

