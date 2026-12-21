# T20: performance (R11, D24)

**Status: phase 1. The script is written and was run only in the short mode, whose numbers are no
evidence and are not in this file. The sections "What was run on", "Result" and "Can the checks fail?"
are filled in after the full run on a clean tree.**

**Namespace lab, one VM, 2 CPUs; client, server, LAN host and iperf3 share the same CPUs. The
throughput is therefore limited by the CPU and is not a network figure.** The WAN is a veth link
between `vl-client` and a router namespace; both busvpn programs run on the same kernel. T23 repeats
the main part between two machines.

```
.venv/bin/python -B evidence/2026-12-21-t20-performance/performance.py --label NAME   # about 22 minutes
.venv/bin/python -B evidence/2026-12-21-t20-performance/performance.py --quick        # about 80 seconds, no evidence
.venv/bin/python -B evidence/2026-12-21-t20-performance/summarize.py runs/NAME        # the tables again, from runs.json
```

It needs `sudo -n`, `iperf3`, `tshark` and `tcpdump`. It takes `lab/.lock` itself (do not put `flock`
around it), starts the lab cold (`down`, `up`, `check`) and removes it at the end, also after Ctrl+C
and SIGTERM. Exit code 0: every check passed, 1: a check failed, 2: the run broke and proved nothing.
The VM must be quiet: another test run or a compile on the same 2 CPUs spoils the numbers, and
check R6 says so.

## What is measured

| Point | Command (in the client's namespace) | Repetitions | Reported |
| :- | :- | :- | :- |
| Throughput | `iperf3 -c HOST -t 10 -J`, and with `-R` | 5 per path and direction | Mbit/s received by iperf3: median, smallest, largest, every run; retransmits of the sender |
| CPU | `utime + stime` of both busvpn processes from `/proc/<pid>/stat`, read just before and just after each throughput run | the same runs | percent of one core for the client and the server, the whole VM in cores, Mbit/s per core of the busier program |
| Reference | `openssl speed -evp aes-256-gcm -seconds 3` on the idle VM, outside the lab, before the series; 6 block sizes, 3 s each | 1 | kilobytes per second of one core by block size (`raw/openssl-speed.txt`). Not a measurement of the VPN and not a check: it is set next to the CPU of the Python loop, to see whether the encryption is the bottleneck |
| Latency | `ping -D -c 100 -i 0.2` (no `-q`, so that every reply is kept) | 5 per path | avg and mdev of each run (ping's own summary), median over the runs, pooled median and 99th percentile |
| Latency under load | the same ping, 40 packets, started when the iperf3 server reports its first second, during a 12 s iperf3 run of the same path | 5 per path | the same |
| Set-up time | the client from the start of its command (`sudo`, `ip netns exec`, Python) to the log line "connected to"; once without and once with `tcpdump` on `eth0` | 10 each | milliseconds; with the capture split in start to SYN, SYN to ServerHello, to the client's answer, to WELCOME, and WELCOME to the line |
| Packet loss | `iperf3 -c HOST -t 10 -J` (the client sends) with 10 ms delay and 0, 0.5, 1 and 2 % loss in each direction | 5 per point and path | Mbit/s, retransmits of the inner connection and of the VPN's connection to port 8443, the share that netem dropped |

Single stream, default buffers, no `--omit` (the slow start is part of the 10 s), a new `iperf3 -s -1`
for every run, runs of the two paths interleaved so that a drift of the VM hits both. Every run
waits until the whole VM has been at most 5 % busy for half a second (a condition, not a sleep).

### The two paths

| | tunnel | baseline |
| :- | :- | :- |
| Route | client, `tun0`, busvpn client, TLS 1.3 over the WAN, busvpn server, `tun0`, firewall of `server-net.sh`, `lan0`, LAN host | client, WAN, the server's WAN address |
| Target | `10.10.20.2`, iperf3 in `vl-lan` | `203.0.113.2`, iperf3 in `vl-server` |

TCP to `10.10.10.1` is blocked by the server's firewall, so the tunnel is measured to the LAN host. What
still differs between the two paths, and so is part of every ratio:

1. The baseline has no user-space program. The kernel moves the packets between veth devices, and TCP
   there builds aggregates of up to 64 KB (GSO), so the baseline runs at tens of Gbit/s: that is the
   speed of the lab's kernel, not of a network. In the tunnel every packet is read from `tun0` by one
   Python thread, framed, encrypted with AES-256-GCM, written to a TCP socket, and the same in reverse.
2. MTU 1400 inside the tunnel against 1500 outside (MSS 1348 against 1448), and `tun0` has no offload.
3. The tunnel path has two more hops: the server forwards from `tun0` to `lan0` (its firewall and
   connection tracking for tunnel traffic), and the LAN host is a namespace of its own.
4. TCP runs inside TCP: iperf3's connection inside the VPN's connection to port 8443.
5. In the tunnel runs four busy processes (iperf3 client and server, busvpn client and server) share
   the 2 CPUs, in the baseline runs two.

## Checks

One line per check in `verdicts.txt`. Every number that makes a run trustworthy is read from counters of
the kernel, because nothing is captured while iperf3 runs.

| Check | What it says | Where the evidence is |
| :- | :- | :- |
| L1 | the lab starts cold and `netns-lab.sh check` says that the LAN is private | `verdicts.txt` |
| C0 | before the client starts, iperf3 to the LAN host fails, and the reason is a timeout (the router drops the packets; a refusal or "unreachable" would be another cause) | `raw/control-no-tunnel.json` |
| R1 | every tunnel run went through the tunnel: the counters of `tun0` grew by at least the bytes that iperf3 delivered, in the direction of the data, and so did the kernel's counters (`ss -tin`: `bytes_acked`, `bytes_received`) of the one TCP connection to port 8443 | `runs.json` (`tun`, `outer`) |
| R2 | every baseline run stayed out of the tunnel: the counters of `tun0` did not move at all, the connection to port 8443 carried at most 4 KiB (keepalives), and `eth0` carried the payload | `runs.json` |
| R3 | the loss took effect: the netem qdiscs on the router passed the payload; at 0 % they dropped nothing, above 0 % they dropped a share within a factor of 3 of the setting | `runs.json` (`netem`) |
| R4 | no run failed silently: an iperf3 error (or no JSON, or no bytes) is a FAIL with its reason, the run is kept and **left out** of the numbers, never counted as 0; a ping that is not answered the same | `runs.json` (`error`), `raw/*.json` |
| R5 | the CPU time that is read belongs to the programs: at least 20 % of a core for both in a tunnel run, at most 5 % in a baseline run | `runs.json` |
| R6 | the VM was at most 5 % busy when each run started | `runs.json` (`quiet`) |
| S1 | every start of the client reached "connected", and the capture holds SYN, ServerHello, the client's answer and a server record of 37 bytes (the WELCOME frame) | `raw/setup-NN-frames.txt` |
| C1 to C3 | nothing is left behind: the PKI, the namespaces, and the real system (`ip -br link`, `ip route`, `ip_forward`, `tcp_no_metrics_save`) unchanged | `verdicts.txt` |

## Choices that matter for the numbers

- **CPU.** `/proc/<pid>/stat` counts what the kernel books to the process. The network work of the
  kernel (softirq) is booked to whichever process is running, so it is partly missing; the VM column
  (`/proc/stat`, all CPUs) is the upper bound. "Mbit/s per core" divides by the busier program and
  assumes that the CPU time grows with the bytes.
- **Loss.** `tc qdisc replace dev c0 root netem delay 10ms loss X% limit 100000` and the same on `s0`,
  both in the router (`vl-wan`). Each packet crosses one of the two on its way (`s0` towards the
  server, `c0` towards the client), so each direction gets 10 ms and X % once, a round trip is 20 ms
  plus the lab's own. The `limit` is raised because 1000 packets would drop at the speed of the
  baseline. With offloading on, TCP builds packets of up to 64 KB and netem drops (and counts) such
  an aggregate as one packet, so the loss per MTU-sized packet is far below the setting. The loss series
  therefore sets `gso_max_segs 1` on `eth0` of the client and of the server (`raw/offload-off.txt`),
  and R3 checks that the share of dropped packets equals the setting. The control (G1, baseline at
  1 % with the offloading left on, `raw/offload-on.txt`) shows the difference.
- **Independent runs.** `net.ipv4.tcp_no_metrics_save=1` in the three namespaces (otherwise Linux gives
  the next connection to the same address the slow start threshold of the last, lossy one), and the
  client starts anew before every tunnel run of the loss series, so that no run inherits the window of
  the VPN's TCP connection from the one before. The sysctl is set in the namespaces only; C3 checks
  the real one.
- **Runs that fail.** The summary uses only runs without an error. A FAIL in R4 therefore shows as a
  smaller n in the tables and a FAIL line, and never as a value of 0.

## What was run on

*To be filled after the full run: commit, tree state, date, kernel, Python, OpenSSL, iperf3.*

## Result

*To be filled after the full run: the tables of `runs/<label>/summary.md`, what they show, outliers
and their explanation.*

## Can the checks fail?

Five breakages, each damages one thing and one check must turn FAIL. `--break NAME`, always in the
short mode; the output of each is `runs/break-NAME/verdicts.txt`.

| `--break` | What is damaged | The check that has to fail |
| :- | :- | :- |
| `tunnel-bypass` | the "tunnel" runs go to the server's WAN address | R1 (and R5) |
| `baseline-through-tunnel` | the "baseline" runs go to the LAN host | R2 (and R5) |
| `loss-not-applied` | netem is set up without the loss, but the script claims it | R3 |
| `iperf-error` | the first tunnel run asks for a port where nobody listens | R4 |
| `cpu-wrong-pid` | the CPU is read from the `sudo` around each program | R5 |

*Results of the runs: to be filled.*

## Files

| Path | Content |
| :- | :- |
| `performance.py` | the script: lab, runs, checks |
| `summarize.py` | the tables from `runs.json`, no lab needed |
| `runs/<label>/verdicts.txt` | the checks and one line per run, as printed |
| `runs/<label>/summary.md` | the tables |
| `runs/<label>/runs.json` | everything that was measured: counters, CPU, round trips, checks per run |
| `runs/<label>/raw/` | iperf3's JSON of every run, ping's output, the packets of every set-up capture as text, `openssl-speed.txt`, `commands.txt` (which command made which file) |
| `runs/<label>/lab/` | the logs of the busvpn programs |
| `runs/<label>/captures/` | the ten captures of the set-up series (git ignores `*.pcap`); they hold the handshake only, no key |

## Not covered

- **Two machines.** All of it is one kernel and veth links; T23 repeats the main part.
- **Packet loss in the other direction** (`-R`) and with several streams.
- **What the CPU is spent on** (TLS against the Python loop): no profile was made.
- **Latency and throughput of other MTUs, other ciphers or another congestion control.**
- **A comparison with another VPN** (WireGuard, OpenVPN): not part of this work.

## Safety of the run

The throwaway PKI is in a directory from `mkdtemp` (mode 0700) outside the repository and is deleted in a
`finally`. No key log is made and no capture runs during the throughput; the ten captures of the
set-up series are lab traffic of the handshake. After SIGKILL nothing can clean up: the next run removes
the namespaces in its cold start and prints a WARNING that names the directory of the PKI.
