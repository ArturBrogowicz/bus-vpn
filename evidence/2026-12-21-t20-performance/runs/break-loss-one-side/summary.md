# T20 performance, 2026-12-21T14:08:33+01:00

Namespace lab, one VM, 2 CPUs; client, server, LAN host and iperf3 share the same CPUs. These are lab figures and not network figures; the CPU table says how busy the programs were.

Commit 4b2c572, tree clean; performance.py is committed. DAMAGED ON PURPOSE (--break loss-one-side): netem drops packets towards the client only, none towards the server (R3). NOT EVIDENCE.

- kernel 6.12.122+deb13-amd64; Python 3.13.5; OpenSSL 3.5.10 1 Dec 2026; iperf 3.18 (cJSON 1.7.15); ping from iputils 20240905; TShark (Wireshark) 4.4.19; tcpdump version 4.99.5
- 2 CPUs (AMD Ryzen 7 7730U with Radeon Graphics), 4016004 kB memory, load average 0.69 at the start, tcp_congestion_control cubic
- 1 runs per point, iperf3 3 s, 10 pings, 10 pings under load, 2 client starts per kind, loss runs of 3 s

Every cell is the median of the repetitions, then the smallest and the largest value in brackets.
n is the number of runs in the cell.

## Throughput, iperf3 -t 3, Mbit/s

iperf3's received bits per second. Retransmits are those of the sending iperf3. The last column
lists every run, sorted, so that an outlier is visible.

| Path | Direction | n | Mbit/s | Retransmits | All runs, sorted |
| :- | :- | :- | :- | :- | :- |
| baseline | fwd | 1 | 40328.1 (40328.1 to 40328.1) | 1659 (1659 to 1659) | 40328 |
| tunnel | fwd | 1 | 532.9 (532.9 to 532.9) | 28 (28 to 28) | 533 |
| baseline | rev | 1 | 42457.0 (42457.0 to 42457.0) | 270 (270 to 270) | 42457 |
| tunnel | rev | 1 | 674.7 (674.7 to 674.7) | 53 (53 to 53) | 675 |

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
| tunnel | fwd | 1 | 60 (60 to 60) | 79 (79 to 79) | 1.44 (1.44 to 1.44) | 672 (672 to 672) |
| baseline | fwd | 1 | 0 (0 to 0) | 0 (0 to 0) | 1.19 (1.19 to 1.19) | (the programs are idle) |
| tunnel | rev | 1 | 79 (79 to 79) | 72 (72 to 72) | 1.60 (1.60 to 1.60) | 855 (855 to 855) |
| baseline | rev | 1 | 0 (0 to 0) | 0 (0 to 0) | 1.08 (1.08 to 1.08) | (the programs are idle) |

## Reference: AES-256-GCM in OpenSSL alone, one core of this VM

`openssl speed -evp aes-256-gcm -seconds 1` runs the cipher that the handshake negotiates
(TLS_AES_256_GCM_SHA384, T19). It is not a measurement of the VPN: it says how fast OpenSSL alone
encrypts blocks of each size in this VM, to set next to the CPU table. A record of the tunnel
carries one packet of at most 1400 bytes, so the 1024-byte column is the nearest. openssl counts
kilobytes of 1000 bytes.

| Block, bytes | 16 | 64 | 256 | 1024 | 8192 | 16384 |
| :- | :- | :- | :- | :- | :- | :- |
| Mbit/s | 362 | 1367 | 4988 | 14548 | 34920 | 39159 |

At the median tunnel throughput of 533 Mbit/s (the client sends), encrypting that many bits at the
1024-byte speed takes 3.7 % of one core. The busier busvpn program used 79 % of a core in those
runs.

## Latency, ping -c 10 -i 0.2, milliseconds

avg and mdev (mean deviation) are ping's own summary of each run, then the median over the runs.
Pooled: the round trip of every reply of all runs together. Loaded: the ping runs next to an
iperf3 run on the same path, the client sending.

| Series | Path | n | avg of a run | mdev of a run | Pooled median | Pooled 99 % | Answered of sent |
| :- | :- | :- | :- | :- | :- | :- | :- |
| idle | baseline | 1 | 0.057 (0.057 to 0.057) | 0.010 (0.010 to 0.010) | 0.061 | 0.069 | 10 of 10 |
| idle | tunnel | 1 | 0.832 (0.832 to 0.832) | 0.075 (0.075 to 0.075) | 0.863 | 0.926 | 10 of 10 |
| loaded | baseline | 1 | 0.025 (0.025 to 0.025) | 0.011 (0.011 to 0.011) | 0.021 | 0.060 | 10 of 10 (0.0 % lost) |
| loaded | tunnel | 1 | 5.496 (5.496 to 5.496) | 2.213 (2.213 to 2.213) | 5.575 | 8.560 | 10 of 10 (0.0 % lost) |

The idle ping must be answered in full (check R4). The loaded ping is not required to be: while
iperf3 fills the tunnel, tun0 drops what does not fit (backpressure, by design), so requests lost
there are a result, and the last column gives their number. The check fails only if the ping tool
fails or gets no reply at all.

iperf3 next to the loaded ping, baseline: 40615.6 (40615.6 to 40615.6) Mbit/s, n = 1
iperf3 next to the loaded ping, tunnel: 558.5 (558.5 to 558.5) Mbit/s, n = 1

## Set-up time of the client, milliseconds

From the start of the command (sudo, ip netns exec, Python and its imports, the TLS context) to
the line 'connected to'. The kind 'capture' also runs tcpdump on the client's eth0, which splits
the time: from the start to the SYN, then on the wire from the SYN to the ServerHello, to the
client's answer (certificate, CertificateVerify, Finished) and to the server's WELCOME (TCP and
the TLS 1.3 handshake with mutual authentication), and last from WELCOME to the line (the client
opens tun0, adds the route and starts to watch the routes).

| Kind | n | Start to 'connected' | Start to SYN | SYN to ServerHello | SYN to the client's answer | SYN to WELCOME | WELCOME to 'connected' | Start to 'connected', in the order of the runs |
| :- | :- | :- | :- | :- | :- | :- | :- | :- |
| plain | 2 | 108 (107 to 110) | - | - | - | - | - | 107 110 |
| capture | 2 | 109 (108 to 110) | 95.5 (95.3 to 95.8) | 2.4 (1.7 to 3.2) | 3.4 (2.5 to 4.3) | 4.2 (3.5 to 5.0) | 9.3 (9.2 to 9.4) | 108 110 |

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
| 0 % | baseline | 1 | 665.8 (665.8 to 665.8) | 100 % | 2 (2 to 2) | - | 0.00 (0.00 to 0.00) | 0.00 (0.00 to 0.00) |
| 0 % | tunnel | 1 | 268.5 (268.5 to 268.5) | 100 % | 203 (203 to 203) | 1 (1 to 1) | 0.00 (0.00 to 0.00) | 0.00 (0.00 to 0.00) |
| 0 % | tunnel / baseline |  | 0.40, ranges apart |  |  |  |  |  |
| 0.5 % | baseline | 1 | 690.1 (690.1 to 690.1) | 104 % | 2 (2 to 2) | - | 0.51 (0.51 to 0.51) | 0.00 (0.00 to 0.00) |
| 0.5 % | tunnel | 1 | 89.5 (89.5 to 89.5) | 33 % | 189 (189 to 189) | 3 (3 to 3) | 0.49 (0.49 to 0.49) | 0.00 (0.00 to 0.00) |
| 0.5 % | tunnel / baseline |  | 0.13, ranges apart |  |  |  |  |  |
| 1 % | baseline | 1 | 721.5 (721.5 to 721.5) | 108 % | 0 (0 to 0) | - | 0.98 (0.98 to 0.98) | 0.00 (0.00 to 0.00) |
| 1 % | tunnel | 1 | 102.7 (102.7 to 102.7) | 38 % | 23 (23 to 23) | 1 (1 to 1) | 0.99 (0.99 to 0.99) | 0.00 (0.00 to 0.00) |
| 1 % | tunnel / baseline |  | 0.14, ranges apart |  |  |  |  |  |
| 2 % | baseline | 1 | 704.9 (704.9 to 704.9) | 106 % | 0 (0 to 0) | - | 1.68 (1.68 to 1.68) | 0.00 (0.00 to 0.00) |
| 2 % | tunnel | 1 | 159.0 (159.0 to 159.0) | 59 % | 964 (964 to 964) | 2 (2 to 2) | 2.21 (2.21 to 2.21) | 0.00 (0.00 to 0.00) |
| 2 % | tunnel / baseline |  | 0.23, ranges apart |  |  |  |  |  |

### What iperf3's own connection saw in the loss runs

From the JSON of iperf3, the sender's side of its TCP connection: the round trip that the kernel
measured (mean and largest of the run), the intervals of one second in which not one byte was
sent, and the time at which the receiver had the last byte (the test itself lasts 3 s; a later end
means that data was still on its way). The path itself takes 20 ms; the rest of a round trip is
time spent waiting somewhere on the way (queues, retransmissions of an outer connection). These
figures do not say where.

| Loss | Path | n | Mean round trip, ms | Largest round trip, ms | Seconds without data (of 3) | Receiver done at, s |
| :- | :- | :- | :- | :- | :- | :- |
| 0 % | baseline | 1 | 21 (21 to 21) | 23 (23 to 23) | 0 (0 to 0) | 3.0 (3.0 to 3.0) |
| 0 % | tunnel | 1 | 23 (23 to 23) | 25 (25 to 25) | 0 (0 to 0) | 3.0 (3.0 to 3.0) |
| 0.5 % | baseline | 1 | 21 (21 to 21) | 24 (24 to 24) | 0 (0 to 0) | 3.0 (3.0 to 3.0) |
| 0.5 % | tunnel | 1 | 26 (26 to 26) | 28 (28 to 28) | 0 (0 to 0) | 3.0 (3.0 to 3.0) |
| 1 % | baseline | 1 | 21 (21 to 21) | 21 (21 to 21) | 0 (0 to 0) | 3.0 (3.0 to 3.0) |
| 1 % | tunnel | 1 | 25 (25 to 25) | 27 (27 to 27) | 0 (0 to 0) | 3.0 (3.0 to 3.0) |
| 2 % | baseline | 1 | 28 (28 to 28) | 42 (42 to 42) | 0 (0 to 0) | 3.0 (3.0 to 3.0) |
| 2 % | tunnel | 1 | 35 (35 to 35) | 53 (53 to 53) | 0 (0 to 0) | 3.0 (3.0 to 3.0) |

Control with the offloading of the devices left on (baseline, setting 1 %, n = 1): 1127.7 (1127.7
to 1127.7) Mbit/s, netem dropped 0.01 (0.01 to 0.01) % of the packets.

