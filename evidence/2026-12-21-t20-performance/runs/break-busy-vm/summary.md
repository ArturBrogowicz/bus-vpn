# T20 performance, 2026-12-21T14:09:56+01:00

Namespace lab, one VM, 2 CPUs; client, server, LAN host and iperf3 share the same CPUs. These are lab figures and not network figures; the CPU table says how busy the programs were.

Commit 4b2c572, tree clean; performance.py is committed. DAMAGED ON PURPOSE (--break busy-vm): a program burns one CPU of the VM during the throughput series (R6). NOT EVIDENCE.

- kernel 6.12.122+deb13-amd64; Python 3.13.5; OpenSSL 3.5.10 1 Dec 2026; iperf 3.18 (cJSON 1.7.15); ping from iputils 20240905; TShark (Wireshark) 4.4.19; tcpdump version 4.99.5
- 2 CPUs (AMD Ryzen 7 7730U with Radeon Graphics), 4016004 kB memory, load average 0.84 at the start, tcp_congestion_control cubic
- 1 runs per point, iperf3 3 s, 10 pings, 10 pings under load, 2 client starts per kind, loss runs of 3 s

Every cell is the median of the repetitions, then the smallest and the largest value in brackets.
n is the number of runs in the cell.

## Throughput, iperf3 -t 3, Mbit/s

iperf3's received bits per second. Retransmits are those of the sending iperf3. The last column
lists every run, sorted, so that an outlier is visible.

| Path | Direction | n | Mbit/s | Retransmits | All runs, sorted |
| :- | :- | :- | :- | :- | :- |
| baseline | fwd | 1 | 31332.7 (31332.7 to 31332.7) | 0 (0 to 0) | 31333 |
| tunnel | fwd | 1 | 382.0 (382.0 to 382.0) | 166 (166 to 166) | 382 |
| baseline | rev | 1 | 35275.6 (35275.6 to 35275.6) | 3 (3 to 3) | 35276 |
| tunnel | rev | 1 | 415.6 (415.6 to 415.6) | 148 (148 to 148) | 416 |

Tunnel / baseline, fwd: 0.01 (ratio of the medians)

Tunnel / baseline, rev: 0.01 (ratio of the medians)

### What the tunnel adds to the bytes

Tunnel runs only, from the kernel's counters. tun0 counts IP packets, so its bytes per payload
byte are the IP and TCP headers of the inner connection (MTU 1400). The outer connection to port
8443 carries those packets plus the 3-byte frame header and the TLS record header and tag. The
counters of eth0 are not used: on the veth links of the lab TCP sends aggregates of up to 64 KB,
which count their headers once.

| Direction | n | tun0 bytes per payload byte | Outer connection bytes per tun0 byte |
| :- | :- | :- | :- |
| fwd | 1 | 1.043 (1.043 to 1.043) | 1.0036 (1.0036 to 1.0036) |
| rev | 1 | 1.043 (1.043 to 1.043) | 1.0036 (1.0036 to 1.0036) |

## CPU time of the two busvpn programs during the throughput runs

utime + stime of the process (all threads, from /proc/<pid>/stat) over the window of the run, in
percent of one core. The VM column is all CPUs together, in cores (of 2): it includes iperf3 and
the kernel's network work, which a process does not show. Mbit/s per core is the throughput
divided by the share of a core that the busier of the two programs used: an extrapolation to a
full core, not a measured capacity (no program was at 100 %).

| Path | Direction | n | client % | server % | VM, cores | Mbit/s per core, extrapolated |
| :- | :- | :- | :- | :- | :- | :- |
| tunnel | fwd | 1 | 42 (42 to 42) | 56 (56 to 56) | 1.99 (1.99 to 1.99) | 683 (683 to 683) |
| baseline | fwd | 1 | 0 (0 to 0) | 0 (0 to 0) | 1.97 (1.97 to 1.97) | (the programs are idle) |
| tunnel | rev | 1 | 48 (48 to 48) | 46 (46 to 46) | 1.97 (1.97 to 1.97) | 859 (859 to 859) |
| baseline | rev | 1 | 0 (0 to 0) | 0 (0 to 0) | 1.97 (1.97 to 1.97) | (the programs are idle) |

## Reference: AES-256-GCM in OpenSSL alone, one core of this VM

`openssl speed -evp aes-256-gcm -seconds 1` runs the cipher that the handshake negotiates
(TLS_AES_256_GCM_SHA384, T19). It is not a measurement of the VPN: it says how fast OpenSSL alone
encrypts blocks of each size in this VM, to set next to the CPU table. A record of the tunnel
carries one packet of at most 1400 bytes, so the 1024-byte column is the nearest. openssl counts
kilobytes of 1000 bytes.

| Block, bytes | 16 | 64 | 256 | 1024 | 8192 | 16384 |
| :- | :- | :- | :- | :- | :- | :- |
| Mbit/s | 360 | 1359 | 4976 | 14506 | 35130 | 38864 |

At the median tunnel throughput of 382 Mbit/s (the client sends), encrypting that many bits at the
1024-byte speed takes 2.6 % of one core. The busier busvpn program used 56 % of a core in those
runs.

## Latency, ping -c 10 -i 0.2, milliseconds

avg and mdev (mean deviation) are ping's own summary of each run, then the median over the runs.
Pooled: the round trip of every reply of all runs together. Loaded: the ping runs next to an
iperf3 run on the same path, the client sending.

| Series | Path | n | avg of a run | mdev of a run | Pooled median | Pooled 99 % | Answered of sent |
| :- | :- | :- | :- | :- | :- | :- | :- |
| idle | baseline | 1 | 0.057 (0.057 to 0.057) | 0.008 (0.008 to 0.008) | 0.058 | 0.068 | 10 of 10 |
| idle | tunnel | 1 | 0.797 (0.797 to 0.797) | 0.063 (0.063 to 0.063) | 0.800 | 0.886 | 10 of 10 |
| loaded | baseline | 1 | 0.034 (0.034 to 0.034) | 0.025 (0.025 to 0.025) | 0.022 | 0.101 | 10 of 10 (0.0 % lost) |
| loaded | tunnel | 1 | 6.307 (6.307 to 6.307) | 2.680 (2.680 to 2.680) | 6.655 | 10.100 | 10 of 10 (0.0 % lost) |

The idle ping must be answered in full (check R4). The loaded ping is not required to be: while
iperf3 fills the tunnel, tun0 drops what does not fit (backpressure, by design), so requests lost
there are a result, and the last column gives their number. The check fails only if the ping tool
fails or gets no reply at all.

iperf3 next to the loaded ping, baseline: 40824.3 (40824.3 to 40824.3) Mbit/s, n = 1
iperf3 next to the loaded ping, tunnel: 558.6 (558.6 to 558.6) Mbit/s, n = 1

## Set-up time of the client, milliseconds

From the start of the command (sudo, ip netns exec, Python and its imports, the TLS context) to
the line 'connected to'. The kind 'capture' also runs tcpdump on the client's eth0, which splits
the time: from the start to the SYN, then on the wire from the SYN to the ServerHello, to the
client's answer (certificate, CertificateVerify, Finished) and to the server's WELCOME (TCP and
the TLS 1.3 handshake with mutual authentication), and last from WELCOME to the line (the client
opens tun0, adds the route and starts to watch the routes).

| Kind | n | Start to 'connected' | Start to SYN | SYN to ServerHello | SYN to the client's answer | SYN to WELCOME | WELCOME to 'connected' | Start to 'connected', in the order of the runs |
| :- | :- | :- | :- | :- | :- | :- | :- | :- |
| plain | 2 | 108 (108 to 108) | - | - | - | - | - | 108 108 |
| capture | 2 | 107 (105 to 108) | 93.8 (93.2 to 94.4) | 2.5 (1.7 to 3.2) | 3.3 (2.6 to 4.1) | 4.2 (3.5 to 5.0) | 8.6 (8.4 to 8.8) | 108 105 |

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
| 0 % | baseline | 1 | 588.9 (588.9 to 588.9) | 100 % | 2 (2 to 2) | - | 0.00 (0.00 to 0.00) | 0.00 (0.00 to 0.00) |
| 0 % | tunnel | 1 | 213.9 (213.9 to 213.9) | 100 % | 36 (36 to 36) | 0 (0 to 0) | 0.00 (0.00 to 0.00) | 0.00 (0.00 to 0.00) |
| 0 % | tunnel / baseline |  | 0.36, ranges apart |  |  |  |  |  |
| 0.5 % | baseline | 1 | 18.7 (18.7 to 18.7) | 3 % | 26 (26 to 26) | - | 0.46 (0.46 to 0.46) | 0.38 (0.38 to 0.38) |
| 0.5 % | tunnel | 1 | 8.6 (8.6 to 8.6) | 4 % | 0 (0 to 0) | 17 (17 to 17) | 0.66 (0.66 to 0.66) | 0.57 (0.57 to 0.57) |
| 0.5 % | tunnel / baseline |  | 0.46, ranges apart |  |  |  |  |  |
| 1 % | baseline | 1 | 13.2 (13.2 to 13.2) | 2 % | 31 (31 to 31) | - | 1.37 (1.37 to 1.37) | 0.88 (0.88 to 0.88) |
| 1 % | tunnel | 1 | 5.0 (5.0 to 5.0) | 2 % | 0 (0 to 0) | 19 (19 to 19) | 0.99 (0.99 to 0.99) | 1.18 (1.18 to 1.18) |
| 1 % | tunnel / baseline |  | 0.38, ranges apart |  |  |  |  |  |
| 2 % | baseline | 1 | 3.8 (3.8 to 3.8) | 1 % | 21 (21 to 21) | - | 2.69 (2.69 to 2.69) | 2.10 (2.10 to 2.10) |
| 2 % | tunnel | 1 | 4.5 (4.5 to 4.5) | 2 % | 0 (0 to 0) | 29 (29 to 29) | 2.30 (2.30 to 2.30) | 1.87 (1.87 to 1.87) |
| 2 % | tunnel / baseline |  | 1.18, ranges apart |  |  |  |  |  |

### What iperf3's own connection saw in the loss runs

From the JSON of iperf3, the sender's side of its TCP connection: the round trip that the kernel
measured (mean and largest of the run), the intervals of one second in which not one byte was
sent, and the time at which the receiver had the last byte (the test itself lasts 3 s; a later end
means that data was still on its way). The path itself takes 20 ms; the rest of a round trip is
time spent waiting somewhere on the way (queues, retransmissions of an outer connection). These
figures do not say where.

| Loss | Path | n | Mean round trip, ms | Largest round trip, ms | Seconds without data (of 3) | Receiver done at, s |
| :- | :- | :- | :- | :- | :- | :- |
| 0 % | baseline | 1 | 21 (21 to 21) | 21 (21 to 21) | 0 (0 to 0) | 3.0 (3.0 to 3.0) |
| 0 % | tunnel | 1 | 27 (27 to 27) | 30 (30 to 30) | 0 (0 to 0) | 3.0 (3.0 to 3.0) |
| 0.5 % | baseline | 1 | 23 (23 to 23) | 26 (26 to 26) | 0 (0 to 0) | 3.0 (3.0 to 3.0) |
| 0.5 % | tunnel | 1 | 290 (290 to 290) | 403 (403 to 403) | 0 (0 to 0) | 3.4 (3.4 to 3.4) |
| 1 % | baseline | 1 | 21 (21 to 21) | 22 (22 to 22) | 0 (0 to 0) | 3.0 (3.0 to 3.0) |
| 1 % | tunnel | 1 | 101 (101 to 101) | 121 (121 to 121) | 0 (0 to 0) | 3.1 (3.1 to 3.1) |
| 2 % | baseline | 1 | 21 (21 to 21) | 22 (22 to 22) | 0 (0 to 0) | 3.0 (3.0 to 3.0) |
| 2 % | tunnel | 1 | 214 (214 to 214) | 342 (342 to 342) | 0 (0 to 0) | 3.3 (3.3 to 3.3) |

Control with the offloading of the devices left on (baseline, setting 1 %, n = 1): 7.6 (7.6 to
7.6) Mbit/s, netem dropped 0.48 (0.48 to 0.48) % of the packets.

