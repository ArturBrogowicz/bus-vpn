# T20 performance, 2026-12-21T11:36:04+01:00

Namespace lab, one VM, 2 CPUs; client, server, LAN host and iperf3 share the same CPUs. The throughput is therefore limited by the CPU and is not a network figure.

Commit 8bfb889, tree clean; the script is committed. Full run.

- kernel 6.12.122+deb13-amd64; Python 3.13.5; OpenSSL 3.5.10 1 Dec 2026; iperf 3.18 (cJSON 1.7.15); ping from iputils 20240905; TShark (Wireshark) 4.4.19; tcpdump version 4.99.5
- 2 CPUs (AMD Ryzen 7 7730U with Radeon Graphics), 4016004 kB memory, load average 0.46 at the start, tcp_congestion_control cubic
- 5 runs per point, iperf3 10 s, 100 pings, 40 pings under load, 10 client starts per kind

Every cell is the median of the repetitions, then the smallest and the largest value in brackets.
n is the number of runs in the cell.

## Throughput, iperf3 -t 10, Mbit/s

iperf3's received bits per second. Retransmits are those of the sending iperf3. The last column
lists every run, sorted, so that an outlier is visible.

| Path | Direction | n | Mbit/s | Retransmits | All runs, sorted |
| :- | :- | :- | :- | :- | :- |
| baseline | fwd | 5 | 32377.1 (31908.8 to 39851.1) | 0 (0 to 685) | 31909 32260 32377 34124 39851 |
| tunnel | fwd | 5 | 538.9 (513.7 to 553.1) | 88 (33 to 124) | 514 538 539 540 553 |
| baseline | rev | 5 | 33002.9 (31459.9 to 33547.8) | 527 (0 to 635) | 31460 32675 33003 33298 33548 |
| tunnel | rev | 5 | 600.3 (588.3 to 610.0) | 81 (16 to 652) | 588 596 600 605 610 |

Tunnel / baseline, fwd: 0.02 (ratio of the medians)

Tunnel / baseline, rev: 0.02 (ratio of the medians)

### What the tunnel adds to the bytes

Tunnel runs only, from the kernel's counters. tun0 counts IP packets, so its bytes per payload
byte are the IP and TCP headers of the inner connection (MTU 1400). The outer connection to port
8443 carries those packets plus the 3-byte frame header and the TLS record header and tag. The
counters of eth0 are not used: on the veth links of the lab TCP sends aggregates of up to 64 KB,
which count their headers once.

| Direction | n | tun0 bytes per payload byte | Outer connection bytes per tun0 byte |
| :- | :- | :- | :- |
| fwd | 5 | 1.040 (1.040 to 1.040) | 1.0036 (1.0036 to 1.0036) |
| rev | 5 | 1.040 (1.040 to 1.040) | 1.0036 (1.0036 to 1.0036) |

## CPU time of the two busvpn programs during the throughput runs

utime + stime of the process (all threads, from /proc/<pid>/stat) over the window of the run, in
percent of one core. The VM column is all CPUs together, in cores (of 2): it includes iperf3 and
the kernel's network work, which a process does not show. Mbit/s per core is the throughput
divided by the busier of the two programs.

| Path | Direction | n | client % | server % | VM, cores | Mbit/s per core |
| :- | :- | :- | :- | :- | :- | :- |
| tunnel | fwd | 5 | 61 (61 to 62) | 83 (81 to 85) | 1.45 (1.42 to 1.48) | 652 (635 to 663) |
| baseline | fwd | 5 | 0 (0 to 0) | 0 (0 to 0) | 1.04 (1.02 to 1.10) | (the programs are idle) |
| tunnel | rev | 5 | 78 (78 to 78) | 74 (73 to 74) | 1.56 (1.56 to 1.57) | 767 (755 to 783) |
| baseline | rev | 5 | 0 (0 to 0) | 0 (0 to 0) | 1.08 (1.05 to 1.09) | (the programs are idle) |

## Reference: AES-256-GCM in OpenSSL alone, one core of this VM

`openssl speed -evp aes-256-gcm -seconds 3` runs the cipher that the handshake negotiates
(TLS_AES_256_GCM_SHA384, T19). It is not a measurement of the VPN: it says how fast OpenSSL alone
encrypts blocks of each size in this VM, to set next to the CPU table. A record of the tunnel
carries one packet of at most 1400 bytes, so the 1024-byte column is the nearest. openssl counts
kilobytes of 1000 bytes.

| Block, bytes | 16 | 64 | 256 | 1024 | 8192 | 16384 |
| :- | :- | :- | :- | :- | :- | :- |
| Mbit/s | 356 | 1359 | 4949 | 14526 | 34813 | 38725 |

At the median tunnel throughput of 539 Mbit/s (the client sends), encrypting that many bits at the
1024-byte speed takes 3.7 % of one core. The busier busvpn program used 83 % of a core in those
runs.

## Latency, ping -c 100 -i 0.2, milliseconds

avg and mdev (mean deviation) are ping's own summary of each run, then the median over the runs.
Pooled: the round trip of every reply of all runs together. Loaded: the ping runs next to an
iperf3 run on the same path, the client sending.

| Series | Path | n | avg of a run | mdev of a run | Pooled median | Pooled 99 % | Replies |
| :- | :- | :- | :- | :- | :- | :- | :- |
| idle | baseline | 5 | 0.060 (0.058 to 0.061) | 0.006 (0.006 to 0.022) | 0.061 | 0.076 | 500 of 500 |
| idle | tunnel | 5 | 0.830 (0.810 to 0.837) | 0.077 (0.069 to 0.221) | 0.843 | 0.958 | 500 of 500 |
| loaded | baseline | 5 | 0.022 (0.021 to 0.023) | 0.004 (0.001 to 0.016) | 0.021 | 0.050 | 200 of 200 |
| loaded | tunnel | 5 | 6.971 (6.191 to 7.151) | 2.477 (2.248 to 2.823) | 6.875 | 12.000 | 200 of 200 |

iperf3 next to the loaded ping, baseline: 36109.9 (32041.0 to 39533.9) Mbit/s, n = 5
iperf3 next to the loaded ping, tunnel: 554.4 (536.5 to 560.1) Mbit/s, n = 5

## Set-up time of the client, milliseconds

From the start of the command (sudo, ip netns exec, Python and its imports, the TLS context) to
the line 'connected to'. The kind 'capture' also runs tcpdump on the client's eth0, which splits
the time: from the start to the SYN, then on the wire from the SYN to the ServerHello, to the
client's answer (certificate, CertificateVerify, Finished) and to the server's WELCOME (TCP and
the TLS 1.3 handshake with mutual authentication), and last from WELCOME to the line (the client
opens tun0, adds the route and starts to watch the routes).

| Kind | n | Start to 'connected' | Start to SYN | SYN to ServerHello | SYN to the client's answer | SYN to WELCOME | WELCOME to 'connected' | Start to 'connected', in the order of the runs |
| :- | :- | :- | :- | :- | :- | :- | :- | :- |
| plain | 10 | 109 (108 to 111) | - | - | - | - | - | 108 109 110 110 109 111 108 108 110 108 |
| capture | 10 | 109 (106 to 114) | 95.9 (93.9 to 101.5) | 2.0 (1.6 to 3.3) | 3.0 (2.6 to 4.3) | 4.0 (3.4 to 5.1) | 9.0 (8.0 to 9.2) | 109 110 107 106 109 112 110 111 108 114 |

## Packet loss on the WAN, iperf3 -t 10, the client sends

netem on the router: 10 ms delay and the loss in each direction, so a round trip is 20 ms plus the
lab's own. Inner retransmits are those of iperf3's own TCP connection, outer retransmits those of
the VPN's connection to port 8443 (tunnel only). Dropped is the share of the packets that crossed
the router and that netem threw away (check R3). The client starts anew before every tunnel run.

| Loss | Path | n | Mbit/s | Share of the same path at 0 % | Inner retransmits | Outer retransmits | Dropped % |
| :- | :- | :- | :- | :- | :- | :- | :- |
| 0 % | baseline | 5 | 700.1 (686.7 to 720.2) | 100 % | 5 (0 to 22) | - | 0.00 (0.00 to 0.00) |
| 0 % | tunnel | 5 | 309.8 (275.3 to 348.1) | 100 % | 390 (155 to 853) | 1 (0 to 2) | 0.00 (0.00 to 0.00) |
| 0 % | tunnel / baseline |  | 0.44 |  |  |  |  |
| 0.5 % | baseline | 5 | 8.3 (7.7 to 9.6) | 1 % | 44 (38 to 47) | - | 0.58 (0.52 to 0.69) |
| 0.5 % | tunnel | 5 | 9.6 (8.0 to 11.7) | 3 % | 0 (0 to 0) | 52 (43 to 67) | 0.53 (0.37 to 0.59) |
| 0.5 % | tunnel / baseline |  | 1.16 |  |  |  |  |
| 1 % | baseline | 5 | 6.7 (6.2 to 7.3) | 1 % | 55 (44 to 64) | - | 0.95 (0.79 to 1.02) |
| 1 % | tunnel | 5 | 6.4 (5.8 to 7.1) | 2 % | 0 (0 to 0) | 57 (50 to 72) | 0.87 (0.80 to 0.99) |
| 1 % | tunnel / baseline |  | 0.96 |  |  |  |  |
| 2 % | baseline | 5 | 3.7 (3.3 to 4.1) | 1 % | 67 (62 to 74) | - | 2.11 (1.87 to 2.26) |
| 2 % | tunnel | 5 | 4.3 (3.6 to 4.5) | 1 % | 0 (0 to 0) | 94 (79 to 96) | 1.87 (1.77 to 1.95) |
| 2 % | tunnel / baseline |  | 1.17 |  |  |  |  |

Control with the offloading of the devices left on (baseline, setting 1 %, n = 5): 51.7 (8.6 to
68.5) Mbit/s, netem dropped 0.14 (0.10 to 0.59) % of the packets.

