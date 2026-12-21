# T20 performance, 2026-12-21T14:02:51+01:00

Namespace lab, one VM, 2 CPUs; client, server, LAN host and iperf3 share the same CPUs. These are lab figures and not network figures; the CPU table says how busy the programs were.

Commit 4b2c572, tree clean; performance.py is committed. DAMAGED ON PURPOSE (--break baseline-through-tunnel): the 'baseline' runs go to the LAN host, through the tunnel (R2). NOT EVIDENCE.

- kernel 6.12.122+deb13-amd64; Python 3.13.5; OpenSSL 3.5.10 1 Dec 2026; iperf 3.18 (cJSON 1.7.15); ping from iputils 20240905; TShark (Wireshark) 4.4.19; tcpdump version 4.99.5
- 2 CPUs (AMD Ryzen 7 7730U with Radeon Graphics), 4016004 kB memory, load average 0.30 at the start, tcp_congestion_control cubic
- 1 runs per point, iperf3 3 s, 10 pings, 10 pings under load, 2 client starts per kind, loss runs of 3 s

Every cell is the median of the repetitions, then the smallest and the largest value in brackets.
n is the number of runs in the cell.

## Throughput, iperf3 -t 3, Mbit/s

iperf3's received bits per second. Retransmits are those of the sending iperf3. The last column
lists every run, sorted, so that an outlier is visible.

| Path | Direction | n | Mbit/s | Retransmits | All runs, sorted |
| :- | :- | :- | :- | :- | :- |
| baseline | fwd | 1 | 621.9 (621.9 to 621.9) | 4 (4 to 4) | 622 |
| tunnel | fwd | 1 | 587.1 (587.1 to 587.1) | 11 (11 to 11) | 587 |
| baseline | rev | 1 | 645.3 (645.3 to 645.3) | 14 (14 to 14) | 645 |
| tunnel | rev | 1 | 619.9 (619.9 to 619.9) | 5 (5 to 5) | 620 |

Tunnel / baseline, fwd: 0.94 (ratio of the medians)

Tunnel / baseline, rev: 0.96 (ratio of the medians)

### What the tunnel adds to the bytes

Tunnel runs only, from the kernel's counters. tun0 counts IP packets, so its bytes per payload
byte are the IP and TCP headers of the inner connection (MTU 1400). The outer connection to port
8443 carries those packets plus the 3-byte frame header and the TLS record header and tag. The
counters of eth0 are not used: on the veth links of the lab TCP sends aggregates of up to 64 KB,
which count their headers once.

| Direction | n | tun0 bytes per payload byte | Outer connection bytes per tun0 byte |
| :- | :- | :- | :- |
| fwd | 1 | 1.044 (1.044 to 1.044) | 1.0036 (1.0036 to 1.0036) |
| rev | 1 | 1.042 (1.042 to 1.042) | 1.0036 (1.0036 to 1.0036) |

## CPU time of the two busvpn programs during the throughput runs

utime + stime of the process (all threads, from /proc/<pid>/stat) over the window of the run, in
percent of one core. The VM column is all CPUs together, in cores (of 2): it includes iperf3 and
the kernel's network work, which a process does not show. Mbit/s per core is the throughput
divided by the share of a core that the busier of the two programs used: an extrapolation to a
full core, not a measured capacity (no program was at 100 %).

| Path | Direction | n | client % | server % | VM, cores | Mbit/s per core, extrapolated |
| :- | :- | :- | :- | :- | :- | :- |
| tunnel | fwd | 1 | 61 (61 to 61) | 85 (85 to 85) | 1.55 (1.55 to 1.55) | 692 (692 to 692) |
| baseline | fwd | 1 | 62 (62 to 62) | 87 (87 to 87) | 1.58 (1.58 to 1.58) | (the programs are idle) |
| tunnel | rev | 1 | 77 (77 to 77) | 74 (74 to 74) | 1.48 (1.48 to 1.48) | 808 (808 to 808) |
| baseline | rev | 1 | 77 (77 to 77) | 73 (73 to 73) | 1.50 (1.50 to 1.50) | (the programs are idle) |

## Reference: AES-256-GCM in OpenSSL alone, one core of this VM

`openssl speed -evp aes-256-gcm -seconds 1` runs the cipher that the handshake negotiates
(TLS_AES_256_GCM_SHA384, T19). It is not a measurement of the VPN: it says how fast OpenSSL alone
encrypts blocks of each size in this VM, to set next to the CPU table. A record of the tunnel
carries one packet of at most 1400 bytes, so the 1024-byte column is the nearest. openssl counts
kilobytes of 1000 bytes.

| Block, bytes | 16 | 64 | 256 | 1024 | 8192 | 16384 |
| :- | :- | :- | :- | :- | :- | :- |
| Mbit/s | 358 | 1368 | 5027 | 14519 | 35128 | 38905 |

At the median tunnel throughput of 587 Mbit/s (the client sends), encrypting that many bits at the
1024-byte speed takes 4.0 % of one core. The busier busvpn program used 85 % of a core in those
runs.

## Latency, ping -c 10 -i 0.2, milliseconds

avg and mdev (mean deviation) are ping's own summary of each run, then the median over the runs.
Pooled: the round trip of every reply of all runs together. Loaded: the ping runs next to an
iperf3 run on the same path, the client sending.

| Series | Path | n | avg of a run | mdev of a run | Pooled median | Pooled 99 % | Answered of sent |
| :- | :- | :- | :- | :- | :- | :- | :- |
| idle | baseline | 1 | 0.961 (0.961 to 0.961) | 0.457 (0.457 to 0.457) | 0.827 | 2.330 | 10 of 10 |
| idle | tunnel | 1 | 0.803 (0.803 to 0.803) | 0.062 (0.062 to 0.062) | 0.831 | 0.871 | 10 of 10 |
| loaded | baseline | 1 | 7.281 (7.281 to 7.281) | 2.319 (2.319 to 2.319) | 6.925 | 11.200 | 10 of 10 (0.0 % lost) |
| loaded | tunnel | 1 | 6.019 (6.019 to 6.019) | 2.267 (2.267 to 2.267) | 5.845 | 8.750 | 10 of 10 (0.0 % lost) |

The idle ping must be answered in full (check R4). The loaded ping is not required to be: while
iperf3 fills the tunnel, tun0 drops what does not fit (backpressure, by design), so requests lost
there are a result, and the last column gives their number. The check fails only if the ping tool
fails or gets no reply at all.

iperf3 next to the loaded ping, baseline: 564.9 (564.9 to 564.9) Mbit/s, n = 1
iperf3 next to the loaded ping, tunnel: 582.6 (582.6 to 582.6) Mbit/s, n = 1

## Set-up time of the client, milliseconds

From the start of the command (sudo, ip netns exec, Python and its imports, the TLS context) to
the line 'connected to'. The kind 'capture' also runs tcpdump on the client's eth0, which splits
the time: from the start to the SYN, then on the wire from the SYN to the ServerHello, to the
client's answer (certificate, CertificateVerify, Finished) and to the server's WELCOME (TCP and
the TLS 1.3 handshake with mutual authentication), and last from WELCOME to the line (the client
opens tun0, adds the route and starts to watch the routes).

| Kind | n | Start to 'connected' | Start to SYN | SYN to ServerHello | SYN to the client's answer | SYN to WELCOME | WELCOME to 'connected' | Start to 'connected', in the order of the runs |
| :- | :- | :- | :- | :- | :- | :- | :- | :- |
| plain | 2 | 105 (105 to 105) | - | - | - | - | - | 105 105 |
| capture | 2 | 112 (110 to 114) | 99.5 (96.9 to 102.2) | 2.2 (2.0 to 2.3) | 3.1 (3.0 to 3.2) | 3.9 (3.8 to 4.0) | 8.9 (8.2 to 9.6) | 114 110 |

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
| 0 % | baseline | 1 | 110.0 (110.0 to 110.0) | 100 % | 2 (2 to 2) | - | 0.00 (0.00 to 0.00) | 0.00 (0.00 to 0.00) |
| 0 % | tunnel | 1 | 337.8 (337.8 to 337.8) | 100 % | 21 (21 to 21) | 0 (0 to 0) | 0.00 (0.00 to 0.00) | 0.00 (0.00 to 0.00) |
| 0 % | tunnel / baseline |  | 3.07, ranges apart |  |  |  |  |  |
| 0.5 % | baseline | 1 | 7.7 (7.7 to 7.7) | 7 % | 0 (0 to 0) | - | 1.10 (1.10 to 1.10) | 0.57 (0.57 to 0.57) |
| 0.5 % | tunnel | 1 | 11.2 (11.2 to 11.2) | 3 % | 0 (0 to 0) | 17 (17 to 17) | 0.69 (0.69 to 0.69) | 0.41 (0.41 to 0.41) |
| 0.5 % | tunnel / baseline |  | 1.45, ranges apart |  |  |  |  |  |
| 1 % | baseline | 1 | 7.2 (7.2 to 7.2) | 7 % | 0 (0 to 0) | - | 1.02 (1.02 to 1.02) | 0.76 (0.76 to 0.76) |
| 1 % | tunnel | 1 | 6.2 (6.2 to 6.2) | 2 % | 0 (0 to 0) | 23 (23 to 23) | 1.82 (1.82 to 1.82) | 1.13 (1.13 to 1.13) |
| 1 % | tunnel / baseline |  | 0.86, ranges apart |  |  |  |  |  |
| 2 % | baseline | 1 | 3.4 (3.4 to 3.4) | 3 % | 0 (0 to 0) | - | 2.48 (2.48 to 2.48) | 1.81 (1.81 to 1.81) |
| 2 % | tunnel | 1 | 5.6 (5.6 to 5.6) | 2 % | 0 (0 to 0) | 39 (39 to 39) | 2.60 (2.60 to 2.60) | 1.78 (1.78 to 1.78) |
| 2 % | tunnel / baseline |  | 1.65, ranges apart |  |  |  |  |  |

### What iperf3's own connection saw in the loss runs

From the JSON of iperf3, the sender's side of its TCP connection: the round trip that the kernel
measured (mean and largest of the run), the intervals of one second in which not one byte was
sent, and the time at which the receiver had the last byte (the test itself lasts 3 s; a later end
means that data was still on its way). The path itself takes 20 ms; the rest of a round trip is
time spent waiting somewhere on the way (queues, retransmissions of an outer connection). These
figures do not say where.

| Loss | Path | n | Mean round trip, ms | Largest round trip, ms | Seconds without data (of 3) | Receiver done at, s |
| :- | :- | :- | :- | :- | :- | :- |
| 0 % | baseline | 1 | 26 (26 to 26) | 26 (26 to 26) | 0 (0 to 0) | 3.0 (3.0 to 3.0) |
| 0 % | tunnel | 1 | 26 (26 to 26) | 29 (29 to 29) | 0 (0 to 0) | 3.0 (3.0 to 3.0) |
| 0.5 % | baseline | 1 | 311 (311 to 311) | 432 (432 to 432) | 0 (0 to 0) | 3.5 (3.5 to 3.5) |
| 0.5 % | tunnel | 1 | 259 (259 to 259) | 382 (382 to 382) | 0 (0 to 0) | 3.5 (3.5 to 3.5) |
| 1 % | baseline | 1 | 165 (165 to 165) | 235 (235 to 235) | 0 (0 to 0) | 3.2 (3.2 to 3.2) |
| 1 % | tunnel | 1 | 257 (257 to 257) | 308 (308 to 308) | 0 (0 to 0) | 3.4 (3.4 to 3.4) |
| 2 % | baseline | 1 | 188 (188 to 188) | 242 (242 to 242) | 0 (0 to 0) | 3.4 (3.4 to 3.4) |
| 2 % | tunnel | 1 | 429 (429 to 429) | 711 (711 to 711) | 0 (0 to 0) | 3.7 (3.7 to 3.7) |

Control with the offloading of the devices left on (baseline, setting 1 %, n = 1): 19.7 (19.7 to
19.7) Mbit/s, netem dropped 0.37 (0.37 to 0.37) % of the packets.

