# T23: the VPN between two machines (stage 1: the scripts and their rehearsal in the lab; stage 2: two runs on the two VMs)

**Status: stage 2 is done, with two runs on two VirtualBox VMs on one laptop, host-only network
192.168.56.0/24.** The runs are `runs/two-vms/` (run 1, 2026-12-21) and `runs/two-vms-2/` (run 2,
2026-12-22).

- **Run 2 is the clean run: client 30 of 30, server 13 of 13, crosscheck 11 of 11, all PASS.** It is the one to
  quote.
- **Run 1 has two failed checks: SV6 on the server and X0 of the crosscheck, and X0 fails only because of
  SV6.** The client passed 30 of 30. SV6 failed because of a procedure error, not a leak of the tunnel: the
  user copied `client.py` to the client VM by scp while the server script was already running, and SV6 counts
  every frame between the two machines that is not the VPN, the baseline iperf3 or the baseline ping. The
  evidence is in the section "Why run 1 failed SV6". The figures of run 1 are shown next to those of run 2,
  nothing was removed.
- Both runs ended on the 30-minute limit of `server.py`, because the client's tar reached the server VM
  later (see "How the two runs ended"). The crosscheck was run by hand afterwards, in both.
- Every number of stage 2 that this README quotes is in a text file that is committed, and the table below is
  made from those files by `figures.py` (`python3 -I -B figures.py --check` compares it byte for byte with
  this README and with `figures.txt`).

Everything under `runs/final-*` is a **lab rehearsal** (one kernel, veth links, a baseline of 30 Gbit/s). It
shows that the scripts work and that their checks can fail. It is **not evidence** about the two VMs, and its
figures must not go into the report.

Every file that stage 2 wrote is labelled: *two VirtualBox VMs on one laptop, host-only network
192.168.56.0/24: not a physical network and not the namespace lab. Both VMs share the laptop's CPUs.*

## What is here

| File | Runs on | What it does |
| :- | :- | :- |
| `client.py` | client VM `BUS-client`, as root | Self-contained (Python standard library, tools that `install-client.sh` installs). Control before the start, phase A (captures with a TLS key log: T19 checks V1 to V3), phase B (T20 figures: iperf3, ping, set-up time, client CPU), end checks, one tar. Refuses to run on the server VM, with another client running, or without the installed client. |
| `server.py` | server VM, as root | `run`: starts `busvpn-server.service` (and `busvpn-lan.service` with it), two temporary iperf3 servers, three small captures and a 1 Hz CPU sampler, waits for the client's tar, stops everything, judges what the server side saw, then runs `crosscheck.py`. `check`: reads only. |
| `crosscheck.py` | wherever the results are | Puts the client's tar and the server's results together: session counts, packet and byte counters, cipher suites, iperf3 connections, baseline pings, marker ping, CPU of both VPN programs per run. |
| `common.py` | server side | Report, log parser, helpers. Not copied to the client VM. |
| `rehearse.py` | lab, as root | Builds the lab and its own server, gateway and web page, runs the three scripts against each other, with deliberate damage if asked, and proves that nothing is left. |
| `rehearse-all.sh` | this VM | Every rehearsal in one go (about 25 minutes). |
| `extract_client.py` | anywhere | Unpacks the text results of a client tar next to it (no captures; every member name is checked, nothing is written outside the destination), and writes `tar-info.txt` (sha256, size and time of the tar). |
| `figures.py`, `figures.txt` | anywhere, no root | Prints the table of the two runs from the committed files and checks it against the client's own `summary.md` and the iperf3 logs of the server VM. `--check`: `figures.txt` and the block in this README are byte for byte its output. |
| `scan_keys.py`, `runs/key-scan.txt` | anywhere | Looks for key material in everything git would commit from this directory, in the files that `.gitignore` keeps out, and in the members of the tars. |
| `runs/` | | The two runs on the VMs (`two-vms`, `two-vms-2`) and the results of the rehearsal (`final-*`). `*.pcap` and `*.tar` are not committed (`.gitignore`). |

## The commands of stage 2, in this order

**Step 0, before anything else: put `client.py` on the client VM.** The VM has no repository (password
login, D37). Either from the server VM:

```
scp evidence/2026-12-21-t23-two-machines/client.py beton@192.168.56.20:
```

or the other way round, with `scp` run on the client VM. In both real runs the second was used
(sshd logged the login from 192.168.56.20, `runs/*/server/sshd-journal.txt`).

**This must be finished before the server script is started.** The server script captures everything between
the two machines from its start on, and SV6 (`server.py`, `ssh = ... time >= last`) accepts SSH frames only
after the end of the last VPN session, where the scp of the results belongs. Any other SSH connection is an
"other IP frame" and fails SV6. Run 1 did step 0 after step 1, see "Why run 1 failed SV6". Run 2 did it in
this order.

**Step 1, server VM** (this machine), in its own terminal, left running:

```
cd ~/VPN-TLS-server/bus-vpn
sudo -n .venv/bin/python -B evidence/2026-12-21-t23-two-machines/server.py run --label two-vms
```

(`--label two-vms-2` for run 2.) It prints `READY: the client script can run now` within about 5 seconds, then
a progress line every 30 seconds. It ends **by itself when the tar of the client has arrived by scp** (in
`/home/beton`), or at once with Ctrl+C, or after 30 minutes. Then it judges, runs the crosscheck and prints
`RESULT: PASS ...` or the failed checks. Results: `evidence/2026-12-21-t23-two-machines/runs/<label>/`. If
the tar arrives after the 30 minutes, the script has already ended and printed the command of
`crosscheck.py` with `TAR` to be replaced; both real runs went this way.

**Step 2, client VM**, in a terminal where the `sudo` password can be typed:

```
sudo python3 -B client.py
```

Expected run time: **about 10 minutes** (9 minutes 34 seconds in the lab; most of it is the measurements
themselves: 200 s of throughput, 200 s of idle ping, 125 s of loaded ping). One line per
check, `PASS` or `FAIL`, is shown, and a progress line with the time for every run (`throughput tunnel fwd #3 ...
Mbit/s`). At the end the script prints the exact `scp` command that sends the tar to the server VM
(`beton@192.168.56.10:`) and the `rm` command that removes the tar and the script. Nothing else has to be
typed on either VM. Ctrl+C at any time ends the run in an orderly way (a second Ctrl+C is ignored until the
clean-up is done). The one way to leave something behind is `kill -9`; the next start then refuses with the
reason.

The client VM is changed in no persistent way: no NetworkManager, firewall or sysctl setting, no file but
the tar (in the directory where the command is typed). `tun0` and the route exist only while the client
program of the script runs. The TLS key log exists for the length of phase A in a private directory
(mode 0700), is deleted right after the key log checks, and is never in the tar.

## What is checked

The IDs of the client script are those of T19 (V) and T20 (R, L, S, C, here with their original
numbers; `R1` to `R6` there are checks of the measurements and not the requirements R1 to R11), plus the
new ones of this test.

| ID | Where | Check | Requirement |
| :- | :- | :- | :- |
| C0, F1 | client | The private network does not answer without the tunnel (curl times out, exit code 28, route not through `tun0`), before the start and after the end. Guard against false success. | R5, R7 |
| V1.1 to V1.5 | client | On the wire only ClientHello and ServerHello are readable; TLS 1.3 only; group 4588 (X25519MLKEM768); cipher 0x1302; the server name is readable (limitation confirmed counts as PASS). | R9, R10, G5, G6 |
| V2.0 to V2.3 | client | The marker ping to 10.10.20.2 is on `tun0` (20 frames) and not on the host-only interface, nor on the interface of the default route, IPv6 included; the same ping after the end leaves with the marker and gets no answer (positive control of the filter). | R5, R6, R7, R10 |
| V3.0 to V3.4 | client | With the key log: CertificateRequest, server Certificate, client CompressedCertificate (zlib, unpacked here), CertificateVerify from both. V3.0: none of these readable without the key log. | R4, R9, G5 |
| K1, K2 | client | The key log is deleted after use; no key log or private key in the results or the tar. | D18 |
| S1, R1, R2, R4, R5, R6 | client | Set-up time of 10 starts; every tunnel run went through `tun0` and its TLS connection (counters of `tun0`, of the TCP connection to port 8443, of the interface); every baseline run stayed out of it; no silent failure; the CPU belongs to the client program; this VM was quiet before every run. **R6 looks at the VM it runs on only.** | R11 |
| E1, E2, F2, F3 | client | Every client program ended on SIGINT with its last line `The VPN has stopped ...`; the VM is as before; nothing is left running. | |
| SV1 to SV9 | server | The server listens on the host-only address only; sessions of `bus-client` from 192.168.56.20 started and ended; the LAN host saw the source 10.10.10.2 (no NAT: iperf3 log of the LAN host, marker on `lan0`); the marker is plaintext on `lan0` and absent from the connection to port 8443; the handshake readable on the server side is the same two messages; nothing else passed between the two machines but TLS to 8443, the baseline iperf3 and the baseline ping; the server program's CPU; captures complete; **the server's own firewall counted what the sessions counted** (`client to LAN` equals the packets from the client, the rules for everything else counted 0). | R3, R6, R10, R11 |
| SF1 to SF3 | server | Both units stopped; links, addresses, routes, rules, `ip_forward`, nftables, namespaces, listening sockets and NetworkManager's connection list as before; no `iperf3` or `tcpdump` of the run left. | |
| X0 to X10 | crosscheck | Both sides' own checks; one session on the server for every start of the client; clock offset between the VMs (put the server's CPU readings next to the client's runs); packets and bytes per session equal on both ends, nothing dropped; same cipher suite; no session outside the run; iperf3 connections equal on both ends, from the tunnel address (no NAT) and from the client's own address; baseline pings equal on both ends; marker ping seen by the LAN host exactly as often as sent; CPU of both programs per run. | R6, R11 |

## Results of stage 2: two VirtualBox VMs on one laptop, host-only network

This is the label of every figure below. It is **not a physical network** and **not the namespace lab**: both
VMs run on one laptop, are connected by the host-only network of VirtualBox (192.168.56.0/24) and share the
laptop's CPUs. The figures say what this set-up did; they are not the figures of a real network.

### What was run

| | Run 1: `runs/two-vms/` | Run 2: `runs/two-vms-2/` (the clean run) |
| :- | :- | :- |
| Commit | `ea140a5`, tree clean (`server/verdicts.txt`, line `commit`; the evidence scripts themselves are not part of that check) | the same |
| Server script | 2026-12-21 19:31:10 to 20:01:13, `server.py run --label two-vms` | 2026-12-22 10:26:36 to 10:56:39, `--label two-vms-2` |
| Client script | `client.py` as root, full plan (5 runs of 10 s, 100 pings, 40 pings under load, 10 starts); started 19:33:20, lasted 574 s | the same plan; started 10:29:42, lasted 576 s |
| Script on the client VM | sha256 `324fde35f76f9a87...` (`client/verdicts.txt`), the same as `client.py` in commit `ea140a5` | the same |
| Server VM | `BUS-server`, 192.168.56.10 on `enp0s8`, 2 CPUs (AMD Ryzen 7 7730U), 4016004 kB, Debian 13, kernel 6.12.122+deb13-amd64 | the same |
| Client VM | `BUS-client`, 192.168.56.20 on `enp0s8`, 2 CPUs and 4016004 kB (as its own header says), Python 3.13.5, OpenSSL 3.5.10 | the same |
| Tools on both | TShark 4.4.19, tcpdump 4.99.5, iperf3 3.18 | the same |
| Not recorded | the VirtualBox version, the host's OS, the load and the power settings of the laptop | the same |

The console of the client script was not saved as a file here; the verdict lines that it printed are the
first part of `client/verdicts.txt`. `server/console.txt` is the console of the server script.

### How the two runs ended

Both ended on the 30-minute limit of `server.py` (`NOTE ended because of the time limit of the run`,
`(1803 s)`), because the client's tar reached the server VM after that. The client script itself had finished
in under 10 minutes. The tar arrived at 20:19:41 in run 1 (18 minutes after the limit) and at 11:31:03 in
run 2 (34 minutes after the limit); both times are the logins in `server/sshd-journal.txt` and the
modification times of the tars (`client/tar-info.txt`). In run 2 the tar was sent twice (reported by the
person at the client VM, not in a file): the sshd journal has no login from the client VM between 10:25:55 and 11:31:03.

`server.py` had ended when the tar came, so it printed `No tar of the client arrived: crosscheck.py was not
run` and the command (`server/console.txt`, last lines). `crosscheck.txt` is the output of `crosscheck.py`
run by hand: it was written 40 seconds (run 1: 20:20:21) and 24 seconds (run 2: 11:31:28) after the tar
arrived; the exact command line was not recorded, the header of the file names the tar and the server
directory. The verdicts of the two sides are what the scripts wrote when they ended. What follows from this:
the automatic part of `server.py` (end on the arrival of the tar, crosscheck by itself) was **not** exercised
on the real VMs, only in the lab.

### Why run 1 failed SV6, and why X0 failed with it

`server/verdicts.txt` of run 1: `FAIL SV6 ... other IP frames: 66`, the five that it lists are from
192.168.56.20 port 57370 to 192.168.56.10 port 22 and back. Every other check of the server passed, and the
crosscheck's X0 ("each side's own checks") fails only because it reads that line; X1 to X10 pass.

What the 66 frames are (`runs/two-vms/server/ssh-frames.txt`, read afterwards from `wan-else.pcap`, which is
not committed; `wan-else.txt` has the same frames):

- all 66 belong to **one** TCP connection, 192.168.56.20:57370 to 192.168.56.10:22 (35 frames to the server,
  31 back), from 19:32:47.522 to 19:32:50.582; no other port occurs;
- `server/sshd-journal.txt`: `Accepted password for beton from 192.168.56.20 port 57370` at 19:32:50, the
  session closed in the same second: the same source port;
- the server sent 98,201 bytes of payload on that connection; `client.py` is 93,439 bytes. That fits the
  copy of `client.py` to the client VM, which is what was done at that time (reported by the person at the client VM; the file
  name is not visible in an SSH capture);
- time line: the server script said `READY` at 19:31:11, the SSH connection was at 19:32:47 to 19:32:50, the
  client script started at 19:33:20, the first VPN session started at 19:33:26 (`server/journal.txt`). The
  connection was over 35 seconds before the first VPN session, so it was not traffic of the tunnel;
- the rest of the capture is exactly what SV6 expects: 1472 frames are 702 ping requests, 702 replies, the 66
  SSH frames and 2 ARP frames; run 2's capture has 1408 = 702 + 702 + 4 ARP and no SSH frame;
- the checks that say that the tunnel did not leak passed in run 1: V2.2 on the client (the marker is not on
  the wire: 0 frames), SV4 on the server (0 frames of the marker on `enp0s8`), SV9 (the firewall's rules for
  everything else counted 0).

So run 1 failed because the instructions put "copy `client.py`" after "start `server.py`". That is a mistake
in the procedure, now corrected in "The commands of stage 2" (step 0 comes first), and not a defect of the
VPN. SV6 did what it was written to do: on the real VMs it caught a connection that was not meant to be
there. The failed verdict is kept as it was printed; nothing in `runs/two-vms/` was edited. Run 2 repeated the
whole run with the SSH login that fetched `client.py` at 10:25:55 (`server/sshd-journal.txt`), before `READY` at
10:26:37: SV6 passes (`other IP frames: 0`).

### The figures

Made by `figures.py` from the committed files (`client/results.json`, `client/verdicts.txt`,
`server/verdicts.txt`, `server/crosscheck.txt`, `server/cpu-per-run.tsv`, the iperf3 logs of the server VM).
It prints nothing if the throughput, the set-up time or the 99 % of the pings differ from the client's own
`client/summary.md`, which `client.py` computed with other code, or if a throughput differs by more than 1 %
from the iperf3 server's log on the other machine. Run it again with `python3 -I -B figures.py`; `--check`
compares the output with `figures.txt` and with the block below, byte for byte.

<!-- figures:begin -->
two VirtualBox VMs on one laptop, host-only network (192.168.56.0/24; not a physical network and not the namespace lab). Run 1 is `two-vms` (client started 20261221-193320), run 2 is `two-vms-2` (client started 20261222-102942).

Checks of the three scripts

| Script | Run 1 | Run 2 |
| :- | :- | :- |
| client.py | PASS, 30 of 30 | PASS, 30 of 30 |
| server.py | FAIL, 12 of 13 (failed: SV6) | PASS, 13 of 13 |
| crosscheck.py | FAIL, 10 of 11 (failed: X0) | PASS, 11 of 11 |

Throughput, iperf3 -t 10, Mbit/s, median (smallest to largest) of 5 runs

| Path | Direction | Run 1 | Run 2 |
| :- | :- | :- | :- |
| baseline | fwd | 5004.2 (3787.2 to 5103.1) | 4629.8 (4539.8 to 4773.5) |
| baseline | rev | 4801.3 (4587.3 to 5298.0) | 4416.9 (4319.5 to 4591.7) |
| tunnel | fwd | 594.5 (504.9 to 617.3) | 569.1 (395.0 to 572.7) |
| tunnel | rev | 536.0 (504.3 to 570.5) | 482.0 (467.8 to 556.3) |
| tunnel as a share of baseline (medians) | fwd | 11.9 % | 12.3 % |
| tunnel as a share of baseline (medians) | rev | 11.2 % | 10.9 % |

Mbit/s of the client against the log of the iperf3 server on the other machine, all iperf3 runs (probe, throughput and loaded), tests paired in order

| Path | Run 1: tests | Run 1: largest difference | Run 2: tests | Run 2: largest difference |
| :- | :- | :- | :- | :- |
| baseline | 16 | 0.08 % | 16 | 0.10 % |
| tunnel | 16 | 0.56 % | 16 | 0.68 % |

Round trip, ping -c 100 -i 0.2 (loaded: 40 pings during an iperf3 run), milliseconds

| Series | Path | Run 1: median of a run (smallest to largest of 5) | Run 1: pooled 99 % | Run 1: answered | Run 2: median of a run (smallest to largest of 5) | Run 2: pooled 99 % | Run 2: answered |
| :- | :- | :- | :- | :- | :- | :- | :- |
| idle | baseline | 0.315 (0.310 to 0.324) | 0.486 | 500 of 500 | 0.526 (0.464 to 0.559) | 0.868 | 500 of 500 |
| idle | tunnel | 1.175 (1.150 to 1.175) | 1.560 | 500 of 500 | 1.520 (1.485 to 1.585) | 2.370 | 500 of 500 |
| loaded | baseline | 0.256 (0.252 to 0.346) | 0.754 | 200 of 200 | 0.332 (0.300 to 0.371) | 0.719 | 200 of 200 |
| loaded | tunnel | 12.200 (9.260 to 19.900) | 45.200 | 198 of 200 | 26.850 (9.070 to 34.100) | 56.600 | 200 of 200 |

Set-up time of the client, milliseconds, median (smallest to largest) of 10 starts

| From the start of the command to 'connected to' | Run 1 | Run 2 |
| :- | :- | :- |
| client | 91 (86 to 99) | 117 (111 to 119) |

CPU time of the two VPN programs during the tunnel runs, % of one core, median (smallest to largest) of 5 runs; the server's readings are one a second

| Series | Direction | Run 1: client | Run 1: server | Run 2: client | Run 2: server |
| :- | :- | :- | :- | :- | :- |
| throughput | fwd | 79.5 (72.8 to 83.3) | 96.8 (95.6 to 98.7) | 83.3 (58.7 to 93.7) | 95.9 (94.5 to 98.4) |
| throughput | rev | 99.3 (98.6 to 99.5) | 87.7 (87.3 to 92.9) | 98.3 (96.5 to 99.6) | 88.6 (74.2 to 89.7) |
| loaded | fwd | 86.9 (83.0 to 94.5) | 95.8 (95.3 to 96.2) | 67.0 (61.7 to 92.1) | 96.1 (95.4 to 98.3) |

The busier of the two VPN programs in each of the 15 tunnel runs of a run set

| | Run 1 | Run 2 |
| :- | :- | :- |
| % of one core, median (smallest to largest) | 96.8 (95.3 to 99.5) | 97.1 (94.5 to 99.6) |
| runs in which the server program used more than the client program | fwd 10 of 10, rev 0 of 5 | fwd 10 of 10, rev 0 of 5 |
<!-- figures:end -->

### Reading the figures

**Measured** (every number is in the block above or in the file named):

- **Throughput.** The tunnel's median is 594.5 Mbit/s forward and 536.0 reverse in run 1, 569.1 and 482.0 in
  run 2: 10.9 to 12.3 % of the baseline between the same two VMs (4416.9 to 5004.2 Mbit/s, no VPN). In all
  ten runs per direction the tunnel gave 395.0 to 617.3 Mbit/s forward and 467.8 to 570.5 reverse. The
  iperf3 server's own log on the other machine agrees with the client's figure for all 64 tests (16 tunnel
  and 16 baseline in each run set), within 0.68 %.
- **Outliers, not removed.** Run 1, baseline forward: 3787.2 Mbit/s in the second run (the other four are
  4972.7 to 5103.1). Run 2, tunnel forward: 395.0 and 401.7 Mbit/s in the third and the first run (the other
  three are 569.1 to 572.7). The cause was **not determined**. The VMs were quiet by the client's R6 and the
  server's SV0, but those two look at their own VM only; the other VM and the laptop are not seen.
- **Run 2 is slower than run 1** in every series although the VMs, the commit and the scripts are the same:
  baseline 4629.8 against 5004.2 Mbit/s forward and 4416.9 against 4801.3 reverse, idle baseline ping 0.526
  against 0.315 ms, set-up 117 against 91 ms. The cause was not measured (the host is not observed). The
  two run sets are two sessions of one set-up on two days, not independent samples; they give a range, not a
  confidence interval. This is the session-to-session variation that `docs/DIFFICULTIES.md` records for
  the lab as well.
- **Round trip.** Idle, the tunnel's median of a run is 1.175 ms (run 1) and 1.520 ms (run 2) against 0.315
  and 0.526 ms without it. Next to a running iperf3 it is 12.200 and 26.850 ms (pooled 99 %: 45.2 and 56.6 ms)
  against 0.256 and 0.332 ms for the baseline. Two of the 200 pings through the tunnel under load in run 1
  got no answer, all others were answered (`answered` column).
- **Set-up time** of the client, from the start of the command to the log line `connected to`: 91 ms (86 to
  99) and 117 ms (111 to 119), 10 starts each.
- **CPU** (`server/cpu-per-run.tsv`; the client's share is the CPU time of its program from `/proc` over the
  run, the server's is read once a second, so a run of 10 s has an error of about 10 %, as X10 says). In
  each of the 15 tunnel runs per run set the busier of the two VPN programs was at 94.5 to 99.6 % of one core
  (run 1: 95.3 to 99.5, run 2: 94.5 to 99.6). Forward (client to LAN) the server program was the busier one in
  all 10 runs of each set (94.5 to 98.7 %), reverse the client program in all 5 (96.5 to 99.6 %). The other
  program was at 58.7 to 94.5 % (client, forward) and 74.2 to 92.9 % (server, reverse).
  The table shows one decimal, as `cpu-per-run.tsv` does; `crosscheck.txt` (X10) and the client's `summary.md`
  print whole numbers (the client in run 1, forward: 79.46 %, which is 79.5 here and 79 there).

**Inference, not measured: that the CPU limits the throughput.** What we would conclude is that in these two
sets the busier program has little CPU left, because both VPN programs are single-threaded Python (the lab
section says so; we did not re-read the code for this) and the busier one is at 94.5 to 99.6 % of a core. It
is **not shown**, for these reasons:

1. In run 2, forward, the server program is at 94.5 to 98.4 % in all five runs while the throughput is 395.0
   to 572.7 Mbit/s: the two slow runs have the server at 98.4 and 95.9 % (`cpu-per-run.tsv`, runs 1 and 3),
   the three others at 97.7, 94.5 and 94.8 %. About the same CPU share goes with about 30 % less
   throughput, so the share does not determine the rate. In the two slow runs the client program was at 59.2
   and 58.7 %, in the others at 83.3 to 93.7 %.
2. A virtual CPU of a VM on a shared laptop has no constant speed (the baseline of run 2 is about 7.5 to 8 %
   lower than that of run 1 with nothing else changed), so "one core" is not the same amount of work in the two
   sets.
3. Nothing was done to test it: no profile, no run with another number of CPUs or another CPU speed. The same
   caution is recorded for the lab (review finding F20 in `docs/DECISIONS.md`): there the throughput was not
   shown to be limited by the CPU either.

**Different environment: the lab rehearsal** (see its section below, not evidence) gave 536 and 584 Mbit/s
with the client program at 62 and 78 % and the server program at 80 and 71 % of a core: one VM, veth links,
iperf3 and both VPN programs on the same two CPUs. The throughput is of the same order, the CPU shares are
lower. We do not compare the two environments any further.

### What the two real runs show, and what they do not

| | Result | Where |
| :- | :- | :- |
| Without the tunnel the private network does not answer | verified in both runs: `curl` to 10.10.20.2 times out (exit code 28), the route leads through `enp0s3`, there is no `tun0`; before the start and after the end | C0, F1; V2.3 (the same ping without the tunnel gets 0 of 10 answers) |
| With the tunnel it does | verified: the page of 10.10.20.2 is fetched; the marker ping is on `tun0` (20 frames) and not on the host-only interface (0 frames) or the interface of the default route | V2.0 to V2.2 |
| The measured traffic took the tunnel | verified: `tun0` counted 1.04 times the iperf3 payload in every tunnel run and 0 packets in every baseline run | R1, R2 |
| What an observer sees | verified: ClientHello and ServerHello only; TLS 1.3, group X25519MLKEM768, `TLS_AES_256_GCM_SHA384`; the server name is readable (limitation confirmed) | V1.1 to V1.5; SV5 |
| Mutual authentication | verified on the wire with the key log: CertificateRequest from the server, a certificate chain of 2 from each side (the client's compressed), CertificateVerify from both | V3.0 to V3.4 |
| No NAT, the LAN host sees the tunnel address | verified: 16 iperf3 connections, all from 10.10.10.2, none from 192.168.56.20 | SV3, X7 |
| Both ends count the same | verified: packets and bytes per session equal on both ends, nothing dropped; the server's firewall counted what the sessions counted (7,210,973 packets in run 1 and 6,101,651 in run 2) | X3, SV9 |
| Nothing left behind | verified on both VMs: links, addresses, routes, `ip_forward`, nftables as before; no program left | F2, F3, SF1 to SF3 |
| No key material | verified for the files in git (see below); the client's key log was deleted after use | K1, K2 |
| That these figures hold for a real network | **not checked**: both VMs are on one laptop | |
| That the CPU limits the throughput | **not checked**, see above | |

### Key material

`python3 -I -B scan_keys.py` looks for the markers of a private key and of a TLS key log and for any PEM block
that is not a certificate. It reads what git would commit from this directory (without the scripts, which
contain the markers as patterns), the files that `.gitignore` keeps out (captures, tars) and every member of
every tar. Its output is `runs/key-scan.txt`: **clean, nothing found**. The files that git would commit are
all text; `git status` shows no `*.pcap` and no `*.tar` (`git check-ignore -v` names the rule for each).

## What was run (stage 1, the rehearsal in the lab; not evidence about the two VMs)

| | |
| :- | :- |
| Commit | `a42f8b2`, tree clean for `src/`, `deploy/`, `scripts/`, `config/` (every `verdicts.txt` says so). The scripts of this directory were committed after the rehearsal, as `ea140a5`. |
| Machine | the server VM: 2 CPUs (AMD Ryzen 7 7730U), 4 GB, Debian 13, kernel 6.12.122+deb13-amd64, Python 3.13.5 |
| Tools | TShark 4.4.19, tcpdump 4.99.5, iperf3 3.18, OpenSSL 3.5.10 |
| Command | `evidence/2026-12-21-t23-two-machines/rehearse-all.sh final` (exit 0; `runs/final-*`; the static part was run once more alone as `rehearse-all.sh final "1 2 3"` after the mypy line was corrected, `runs/final-static.log`) |
| Lab | `lab/netns-lab.sh`: `vl-client`, `vl-wan`, `vl-server`, `vl-lan` and a throwaway PKI per run. The server and the web page of the LAN host are started by `rehearse.py` in the place of the two systemd units. |

### Result: 33 of 33 rehearsal checks passed

| Part | Result |
| :- | :- |
| `ruff check`, `ruff format --check`, `mypy` (strict, `--follow-imports=silent`), `shellcheck` | clean (`runs/final-static.log`); `ruff check .` from the root is clean |
| Refusals on this VM (read only) | 7 of 7: not root; this is the server VM; no `busvpn`; no config; `server.toml` next to the config; another `busvpn client` running; `server.py` without root. Each ends with exit code 2 and the right reason; nothing is left behind |
| `server.py check` on this VM (read only) | `READY for run`; both units inactive; the journal parser read the real journal of the last 7 days (7 sessions, the last one that of T22 at 17:53:41, 270 s, 8 packets, 968 bytes to the client) |
| Full run (`runs/final-full`, with the default route of the client on another interface, as on the real VM) | client 30 of 30 in 574 s, server 13 of 13, crosscheck 11 of 11 |
| Plain lab, quick plan (`runs/final-quick`) | client 30 of 30, server 13 of 13, crosscheck 11 of 11 |
| Ctrl+C twice while the key log exists (`runs/final-interrupt-sigint`) | exit code 2, no file under `/tmp/t23-*`, no process, no `tun0`; the key log was there (992 bytes) |
| `kill -9` instead (`runs/final-interrupt-sigkill`) | the negative control: the same test **does** see the leftovers (key log and results) and they are then deleted by the rehearsal |
| Nothing left behind | after every run: no namespace, no `/tmp/t23-*`, the real system unchanged (links, routes, `ip_forward`, nftables, namespaces) |

### Deliberate damage: every check can fail

Each damage is made inside the script (`--break NAME` of `client.py`, `server.py`) and the rehearsal
compares the checks that failed with the set that the damage must cause. The sets below are the target
check plus the checks that look at the same fault from another side. Nothing else failed.

| Damage | Client | Server | Crosscheck | Why these |
| :- | :- | :- | :- | :- |
| `ping-around-tunnel`: the marker ping is bound to the host-only interface | V2.1, V2.2 | SV3, SV4 | X0, X9 | The ping is on the wire, not on `tun0`; the LAN host never saw it |
| `ping-via-default-route` (with the split default route): bound to the interface of the default route | V2.1, V2.2 | SV3, SV4 | X0, X9 | Only the narrow capture on the default route's interface sees it (the host-only capture shows 0 frames, the route capture 10): the capture that is specific to the real VM works |
| `control-in-tunnel`: the control ping is sent while the tunnel is up | V2.3 | none | X0, X9 | The LAN host saw 20 requests where the client claims 10 |
| `no-key-log`: the client runs without `--keylog` | V3.1 to V3.4 | none | X0 | V3.0 (nothing readable without a key) still passes |
| `keep-keylog`: the key log is not deleted | K1 | none | X0 | K2 (not in the tar) passes, the clean-up at the end removes the file |
| `tunnel-bypass`: the "tunnel" runs go to the server's own address | R1, R4, R5 | SV3 | X0, X6, X7, X8 | R1 is the target; R4 (no load reached the tunnel) and R5 (the client program at 0 % CPU) see the same fault; the LAN host got no iperf3 connection |
| `baseline-through-tunnel`: the "baseline" runs go to the LAN host | R2, R5 | none | X0, X6, X7, X8 | R2 is the target; R5 sees the client program busy during the baseline |
| `busy-vm`: a program burns a CPU during the throughput series | R6 | none | X0 | |
| `leave-iperf3` (server): the LAN host's iperf3 server is not stopped | none | SF3 | X0 | |
| `change-node` (server): a dummy link is added to the server's node | none | SF2 | X0 | The diff shows the new link |

The first expectations were narrower: target check only, and `K1` for `no-key-log`. The first runs showed
what had been left out (`R4`/`R5` next to `R1`, `R5` next to `R2`, the other side's view of a ping that never
arrived, and that `K1` passes when there was no key log). Each extra failure was checked and every one is
the same fault seen by a check designed to see it. The sets in `rehearse.py` (`EXPECT`) are the corrected
ones. No unrelated check failed in any run.

Mutations of a finished pair of results (`rehearse.py --mutate NAME --from-run runs/final-full`, six of six
as expected, `runs/final-mutate-*.log`): one packet more in the server's count (X3); a session line
missing (X1, and X2 and X3 because the sessions are paired in order); one more iperf3 connection (X6); a
connection from the server's own address in the LAN host's log (X7); a marker reply less (X9); another
cipher suite in the journal (X4).

### The figures of the lab rehearsal (not evidence, see the top)

From `runs/final-full/client/*.tar`, `summary.md`. Median, smallest and largest of 5 runs. The baseline is
a veth link with no physical limit; on the real VMs it will be the host-only network, and the tunnel
will be compared with that. (The figures of the two VMs are in "Results of stage 2".)

| | Baseline | Tunnel |
| :- | :- | :- |
| iperf3 -t 10, client to server, Mbit/s | 35053 (32598 to 36363) | 536 (517 to 564) |
| iperf3 -t 10, reverse, Mbit/s | 37053 (36935 to 39958) | 584 (578 to 625) |
| idle ping, avg of 100, ms | 0.077 (0.075 to 0.079) | 0.800 (0.798 to 0.819) |
| ping next to iperf3, avg of 40, ms | 0.030 (0.027 to 0.031) | 6.55 (6.11 to 7.44) |
| CPU of the client program | 0 % | 62 % (fwd), 78 % (rev) of a core |
| CPU of the server program (crosscheck X10) | | 80 % (fwd), 71 % (rev) of a core |
| set-up time of the client, 10 starts, ms | | 88 (85 to 89) |

Both VPN programs are single-threaded Python on a 2-CPU VM: at about 550 to 600 Mbit/s one core of each is
80 % busy. In stage 2 both VMs share the laptop's CPUs, so expect lower numbers and a wider spread; they
are to be reported with that label.

What stage 2 showed of that expectation ("Results of stage 2"): the baseline is lower (4416.9 to 5004.2
Mbit/s, not 35 000), the median of the tunnel is of the same order (482.0 to 594.5 Mbit/s, not lower), and the
spread of five runs is wider in run 2 (395.0 to 572.7 Mbit/s forward) than in the lab (517 to 564).

## What stayed untested after stage 1 (written then; the status after stage 2 is in the next section)

- **The real units.** `SystemdTarget` (`systemctl start/stop`, `journalctl` for the window, the namespace
  `busvpn-lan`, `lan0` in the host namespace, `nmcli`) cannot be exercised before stage 2: starting the
  units is a change of the real VM that stage 1 must not make. Read only, we ran `systemctl is-active` and
  `show`, `journalctl` and the log parser against the real journal (`server.py check`). In the lab the same
  `serve()` runs with a `LabTarget`, which does what the units do in the same order.
- **The real client VM.** Nothing could be run there. Its default route is probably on another interface
  than `enp0s8`; `--split-default` rehearses that, and found a defect of the script itself (an empty capture on the
  default route's interface counted as a lost capture). What cannot be rehearsed: background traffic of a
  real desktop VM on `enp0s8` (mDNS, LLMNR, SSDP, IGMP are listed and allowed in V2.2, anything else
  fails with a list), the SSH session of the person who runs the script, and a client VM that is not quiet (R6 then fails, which
  is the point).
- **Loss and delay.** No `netem` on a real interface, so the loss series stays a lab result (T20).
- **Quiet VMs.** R6 and SV0 look at the VM they run on. The other VM can still be busy, and the laptop's
  CPUs are shared. This limits how far a figure can be trusted, and the README of stage 2 must say so.
- **Server captures are not for the whole run.** At the speed of the throughput runs a capture of the
  whole run would be gigabytes and would load the VM that is measured. The captures cover the handshake
  and the marker ping (limited by packet count, 4000) and everything between the two machines except the
  TLS to port 8443 and the iperf3 data (complete, small). Phase A is counted exactly (SV3, SV5, X9), and
  the figures of phase B are cross-checked by counters instead: the sessions' counters (X3), the firewall's
  (SV9), the iperf3 logs (X6, X7).
- **Clocks.** X2 reports the offset between the clocks of the two VMs. The CPU per run (X10) uses it. If
  the offset is not the same for every session (more than one second apart), X2 fails.
- **Only one client run per server run.** A second run of the client script against the same server run
  would count 20 marker pings and fail X9: start the server script again with a new label.

## What stays untested after stage 2, and why

- **A physical network.** Both VMs are on one laptop and talk over VirtualBox's host-only network, a software
  switch on the same host. There is no real link: no propagation delay, no loss, no real network card. The
  figures hold for this set-up only.
- **What limits the throughput.** The CPU is the suspect, and it is not shown (see "Reading the figures").
  Showing it needs an experiment: a profile of the busy program, or runs with another CPU speed or number of
  CPUs. Not done.
- **Why run 2 is slower than run 1, and what the outliers are.** The host is not observed: the VirtualBox
  version, the host's OS, the laptop's load and power settings were not recorded.
- **The automatic end of `server.py`.** Waiting for the tar, ending when it arrives and running the
  crosscheck by itself was exercised in the lab only. Both real runs ended on the time limit, and the
  crosscheck was run by hand. The 30 minutes were not enough in either run: the tar arrived 18 and 34 minutes
  after the limit.
- **A run of the whole procedure without a failed check and without help.** Run 2 is clean in all three
  scripts, but it is the second attempt: run 1's procedure error (step 0 after step 1) was found by SV6 and
  corrected.
- **Loss, delay and reordering on a real interface.** No `netem` on the host-only interface (as in stage 1).
- **More than one client, a revoked or a foreign certificate, a restart of the server, reconnection.**
  Outside T23. In the namespace lab, `tests/integration/test_sessions.py` (a second client),
  `test_refusal.py` and `test_crl.py` (a revoked certificate), and `test_reconnect.py` (an interrupted line,
  a server killed and started again) cover parts of it; they were not repeated between two machines.
- **The whole run on the wire.** The server's capture of the TLS connection is limited to 4000 frames (SV8:
  `4000 captured (limit 4000)`), so it holds the handshake and the start of the transfer. The bulk of the
  traffic is judged by counters (X3, SV9) and by the iperf3 logs on both machines (X6, X7), not by frames.
- **The quiet of the other VM and of the laptop.** R6 and SV0 look at their own VM only.

## Layout of `runs/`

**The two runs on the VMs, `runs/two-vms/` and `runs/two-vms-2/`:**

- `client/`: the tar of the client script, `t23-client-BUS-client-<time>.tar` (**not committed**: it holds
  the captures), next to the text that `extract_client.py` unpacked from it: `summary.md`, `verdicts.txt`,
  `results.json`, `commands.txt`, `raw/` (iperf3 JSON, ping and tool output, logs of the client program) and
  `tar-info.txt` (sha256, size and time of the tar). The captures stay in the tar (`pcaps/`). There is no
  `client-console.txt`: the console was not saved, its verdict lines are the head of `verdicts.txt`.
- `server/`: what `server.py` wrote: `verdicts.txt`, `console.txt` (the console of the script as it was
  printed), `crosscheck.txt` (from `crosscheck.py`, run by hand after the tar had arrived), `cpu-per-run.tsv`,
  `cpu-samples.tsv`, `results.json`, `journal.txt`, `journal-iso.txt`, `iperf3-lan.log`,
  `iperf3-baseline.log`, `firewall-counters.json`, `wan-*.txt`, `lan-*.txt`, `*.tcpdump.txt`,
  `system-before.txt`, `system-after.txt`; the captures `wan-8443.pcap`, `wan-else.pcap`, `lan.pcap` (**not
  committed**). Added by hand afterwards, and not written by `server.py`: `sshd-journal.txt` (both runs) and
  `ssh-frames.txt` (run 1: the frames behind SV6).

Next to the scripts: `figures.txt` (the figures of both runs) and `runs/key-scan.txt` (the output of
`scan_keys.py`).

**The lab rehearsal, `runs/final-*`:**

`runs/<label>/` holds `client-console.txt` (what `client.py` printed), `client/` (its tar), `server/` (the
server's verdicts, journal, iperf3 logs, captures, counters, `crosscheck.txt`, `cpu-per-run.tsv`),
`lab/` (logs of the lab's programs), `rehearsal.txt` (the checks of `rehearse.py` itself).
`runs/<label>.log` is the console output of the whole rehearsal. The run of the damage `keep-keylog` is in
`final-client-keep-key-log` (renamed afterwards, because `.gitignore` ignores every path with `keylog`; the
files inside still carry the old label).
