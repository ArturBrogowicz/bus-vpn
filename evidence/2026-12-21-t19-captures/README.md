# T19: what a capture shows (R3, R4, R9, R10)

Result of 2026-12-21. **Namespace lab on one VM, not the two-machine evidence of T23.** The WAN is
a veth link between `vl-client` and a router namespace; both programs run on the same kernel.

One script, one command, 14 seconds:

```
.venv/bin/python -B evidence/2026-12-21-t19-captures/captures.py [--label NAME]
```

It needs `sudo -n`, `tshark` and `tcpdump`. It takes `lab/.lock` itself (do not put `flock` around it)
and removes whatever an earlier run left in the lab before it starts. Exit code 0: every check passed,
1: a check failed, 2: the run broke and proved nothing. Output of a run goes to the terminal and to
`runs/<label>/verdicts.txt`; every tshark call is kept as text in `runs/<label>/raw/<name>.txt` with
its exact command; captures are in `runs/<label>/captures/` (git ignores `*.pcap`).

## What was run on

| | |
| :- | :- |
| Commit, first three runs (`runs/run1` to `run3`) | `3692621` **plus uncommitted changes**: `src/busvpn/cli.py`, `client.py`, `link.py` (F10/D35, changed at the same time) and `tests/integration/tools.py` (for this test: `Capture.stop(allow_empty=False)`) |
| Commit, repeated three runs (`runs/clean-run1` to `clean-run3`) | `a56ecec`, **tree clean** (the header of each `verdicts.txt` says `tree clean`; `git status` showed only the untracked results of T20). The same command with `--label clean-run1` and so on, after `src/` of F10/D35 was committed |
| Commit, runs of the current script (`runs/clean2-run1` to `clean2-run3`, `runs/break-ipv6-leak`) | `4b2c572`, **tree clean**. Made after the T20b changes of `captures.py` (below): V1.5 says that PASS means "limitation confirmed", and V2.2 looks at IPv6 frames too. Use these three for the table that follows |
| A separate check run (`runs/check-run`) | a verification run of the first version, 10:26:53, commit `3692621` with the same uncommitted changes as `run1` to `run3` (`src/busvpn/cli.py`, `client.py`, `link.py`, `tests/integration/tools.py`); 21 of 21 PASS. It is a fourth, independent run of that version, not one of the three groups, and it has no cold-start record |
| Tools | TShark 4.4.19, tcpdump 4.99.5, OpenSSL 3.5.10 (the library of Python's `ssl`), Python 3.13.5, kernel 6.12.122+deb13-amd64 |
| PKI | a throwaway PKI made by `scripts/pki/create.sh` for each run (new certificates and fingerprints every time), deleted at the end |

## Result: nine cold starts, 21 of 21 checks each

Before each run an empty `ip netns list`; after each run an empty `ip netns list` again
(`runs/cold-starts.txt` for the first three, `runs/clean-cold-starts.txt` for the three on the clean tree
of `a56ecec`, `runs/clean2-cold-starts.txt` for the three of the current script; all exit code 0, 21 of 21
checks, 14 s each). The six `verdicts.txt` of the first two groups are identical after removing the date,
the certificate fingerprints, the client port and the run time (`diff` of the normalised files, see the
end of this file); the only line that differs between those two groups is the `commit` line. The three
of the current script differ from the older six in the lines of V1.5 and V2.2 (and the commit line), and
from each other only in the number of ICMPv6 frames in V2.2 (6, 8 and 6: the lab's own links announce
themselves a little differently each time). The numbers, which are those of the three current runs
(`runs/clean2-run1` to `clean2-run3`) and, but for the two lines named, of the six before:

| Check | Claim | What the capture showed | Filter (tshark `-Y`) |
| :- | :- | :- | :- |
| L1 | The LAN is private without the tunnel | `netns-lab.sh check`: "WAN works, LAN is private" | |
| V1.1 | Only ClientHello and ServerHello are readable | `ClientHello(1)` from the client, `ServerHello(2)` from the server, nothing else | `tls.handshake` |
| V1.2 | TLS 1.3 only | ClientHello offers `0x0304` and nothing else, ServerHello chose `0x0304` | `tls.handshake.type==1 \|\| tls.handshake.type==2`, field `tls.handshake.extensions.supported_version` |
| V1.3 | Key exchange | group **4588 = X25519MLKEM768** (tshark names it); the ClientHello offered key shares for 4588 and 29 (x25519) | same filter, field `tls.handshake.extensions_key_share_group`; `-V` for the name |
| V1.4 | Cipher suite | `0x1302` = **TLS_AES_256_GCM_SHA384**; the client's own log says the same | `tls.handshake.type==2`, field `tls.handshake.ciphersuite` |
| V1.5 | Limitation (PASS means: the limitation is **confirmed**, the weakness is there as documented; the check FAILs only if the name is *not* in plaintext) | the server name `vpn.bus.lab` is in the ClientHello in plaintext (SNI): anybody on the WAN sees which name the client connects to | `tls.handshake.type==1`, field `tls.handshake.extensions_server_name` |
| V2.1 | The marker goes through the tunnel | `ping -p` marker `BUSVPN-MARKER-01`, 10 pings to 10.10.20.2: **20 frames on tun0** (10 requests, 10 replies), 10/10 answered, `ip -s link` of tun0: 10 sent and 10 received, the route to the LAN host leads through tun0 | `frame contains "BUSVPN-MARKER-01"` |
| V2.2 | and not through the WAN | marker on client eth0: **0 frames**; frames with a 10.10.x.x address: 0; IPv4 frames that are not TCP 8443: 0; **IPv6 frames that are not ICMPv6: 0**; the ICMPv6 frames that there are (6, 8 and 6 in the three runs, for example 1 x type 133 router solicitation, 1 x 135 neighbour solicitation, 4 x 143 MLDv2 report) are the lab's own links announcing themselves, and the marker filter, which looks at the bytes of any frame, covers them; in the ping window the WAN carried 1090 bytes of TLS data to the server and 1090 back (10 pings are 10 x 109 bytes: 84 echo + 3 frame header + 22 TLS) | the same, `(ip.addr==10.10.10.0/24 \|\| ip.addr==10.10.20.0/24)`, `ip && !(tcp.port==8443)`, `ipv6 && !icmpv6`, `icmpv6` (`raw/v2-wan-other-ipv6.txt`, `raw/v2-wan-icmpv6.txt`) |
| V2.3 | **Positive control** | after the client has ended (F1) the same ping leaves through eth0: marker on the WAN **10 frames**, 10 frames with a 10.10.x.x address, 0/10 answered. The filter of V2.2 does find the marker, and the LAN is unreachable without the tunnel | the same two filters on `plain-wan-no-vpn.pcap` |
| V3.0 | **Control for V3** | the capture of the accepted client read without the key log: 0 frames with type 11, 13, 15 or 25 | `tls.handshake.type==11 \|\| ==13 \|\| ==15 \|\| ==25` |
| V3.1 | CertificateRequest from the server | 1 message (type 13); the server offers certificate compression, algorithms 1 and 3 (zlib, zstd). The key log has 6 lines | `tls.handshake.type==13` + key log |
| V3.2 | Server certificate | `Certificate(11)` from the server, chain of 2: `vpn.bus.lab` (issued by BUS VPN Intermediate CA), BUS VPN Intermediate CA (issued by BUS VPN Root CA); no self-signed root is sent; leaf fingerprint equals `server.chain.crt` | `tls.handshake.type==11 && ip.src==203.0.113.2`, field `tls.handshake.certificate` |
| V3.3 | Client certificate | **`CompressedCertificate(25)` from the client, not type 11** (see below). Unpacked: chain of 2, `client1` (issued by the Intermediate CA), the Intermediate CA; leaf fingerprint equals `client1.chain.crt` | `tls.handshake.type==25 && ip.src==198.51.100.2`, fields `tls.compress_certificate.*` |
| V3.4 | CertificateVerify both ways | type 15 from the client and from the server | `tls.handshake.type==15` + key log |
| V4.0 | Control for V4.2 | the accepted client read with the key log: 0 alerts 44 | `tls.alert_message.desc==44` + key log |
| V4.1 | A revoked client, without the key log | 0 frames with an alert. The last segment with data from the server (frame 9, 24 bytes) is TLS application data; the client ended with exit code 4 | `tls.alert_message`; `ip.src==203.0.113.2 && tcp.len>0 && tls.app_data` |
| V4.2 | the same capture, with the key log | **frame 9 from the server is an alert, level 2 (fatal), description 44 = certificate_revoked** | `tls.alert_message.desc==44` + key log |
| V4.3 | Both programs agree | client: "The peer refused our certificate: it has been revoked."; server: "The peer's certificate was refused: it has been revoked." | |
| C1 to C3 | Nothing left behind | the 2 key logs and the PKI deleted; no namespace; `ip -br link`, `ip route` and `ip_forward` of the real system unchanged | |

The handshake as it reads with the key log (`raw/v3-handshake.txt`, `c` client, `s` server):
`c>ClientHello s>ServerHello s>EncryptedExtensions s>CertificateRequest s>Certificate
s>CertificateVerify s>Finished c>CompressedCertificate c>CertificateVerify c>Finished`.
Without the key log only the first two exist.

### A surprise for the documents: the client's certificate is message type 25, not 11

The expectation written down before the run was "type 11 in both directions". On the wire the server sends type 11, the
client sends type **25, CompressedCertificate** (RFC 8879). Cause: the server's CertificateRequest
(V3.1) contains the `compress_certificate` extension (zlib and zstd), and OpenSSL 3.5 on the client
answers with zlib. It is not a defect: the content is the same Certificate message. But Wireshark
4.4.19 shows only "Compressed Certificate" with the compressed bytes, no subject and no X.509 tree
(it does not decompress it). So a screenshot of the client's certificate in Wireshark shows no
name. The script therefore unpacks the bytes with `zlib` from the standard library, reads the
certificates from the Certificate message (RFC 8446, 4.4.2), prints their subjects with `openssl x509`
and compares the sha256 fingerprint of the leaf with the file that the client was started with. If a
client sends type 11 (another OpenSSL without zlib), the script reads that instead.

## Can the checks fail? Seven breakages, each on purpose

`--break NAME` damages the setup. Output: `runs/break-<name>/verdicts.txt` and `runs/breakages.txt`
(exit code 1 and an empty `ip netns list` after each). Only `verdicts.txt` is kept for the six first
runs, so the `raw/` names that its lines mention are not there; rerun the command to get them. The
seventh, `ipv6-leak`, was made with the current script (`4b2c572`) and keeps its `raw/` (text only; the
captures and logs were removed). The six first breakages were **not** rerun with the current script: they
ran on `3692621` and `a56ecec`, before V2.2 looked at IPv6, and show the V2.2 text of that time.

| `--break` | What is damaged | Result |
| :- | :- | :- |
| `tun-on-eth0` | the capture "inside the tunnel" is taken on eth0, not tun0 | **V2.1 FAIL**: marker on "tun0" 0 frames, expected 20 (the zero on the wrong interface is the reason the positive control exists) |
| `ping-around-tunnel` | the marker ping is bound to eth0 (`ping -I eth0`) and bypasses the tunnel | **V2.1 FAIL**: 0 frames on tun0, tun0 counted 0 packets, 0/10 answered. **V2.2 FAIL**: marker on the WAN 10 frames, 10 frames with a 10.10.x.x address, 10 IP frames that are not TCP 8443 |
| `control-in-tunnel` | the control ping is sent while the client still runs | **V2.3 FAIL**: the route leads through tun0, marker on the WAN 0 frames, expected 10, 10/10 answered |
| `no-key-log` | the clients are started without `--keylog` | **V3.1, V3.2, V3.3, V3.4, V4.2 FAIL**, each with "the key log has 0 lines, was --keylog given?". V3.0 and V4.1 stay PASS, as they should |
| `expect-x25519` | the expected group is 29 instead of 4588 | **V1.3 FAIL**: "4588 = X25519MLKEM768 ..., expected 29 = x25519" |
| `ipv6-leak` | after the tunnel ping, a UDP packet to `ff02::1` leaves through eth0 (IPv6, not ICMPv6: what a program that ignores the tunnel would send) | **V2.2 FAIL**: "IPv6 frames that are not ICMPv6: 1" (`runs/break-ipv6-leak/verdicts.txt`, `runs/breakages.txt`). Before this check looked at IPv6, such a packet passed V2.2 (its filter `ip` is IPv4 only); the other 20 checks stay PASS |
| `tls12-server` | the server is `openssl s_server -tls1_2`, the client `openssl s_client` | **V1.1 FAIL**: ClientHello, ServerHello, Certificate, ServerKeyExchange, CertificateRequest, ServerHelloDone and the client's Certificate, ClientKeyExchange and CertificateVerify are readable. **V1.2, V1.3, V1.4 FAIL** (no TLS 1.3, no key share, suite `TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384`) |

The real way around the tunnel, a route to 10.10.20.2 through eth0 added while the client runs, ends
the client within milliseconds (D33, T14c) and is not usable as a breakage here.

## Files

| Path | Content |
| :- | :- |
| `captures.py` | the script |
| `runs/run1`, `run2`, `run3`, `runs/clean-run1`, `clean-run2`, `clean-run3` (the same on the clean tree, commit `a56ecec`), and `runs/clean2-run1`, `clean2-run2`, `clean2-run3` (the current script, commit `4b2c572`) | `verdicts.txt`; `raw/` (25 tshark outputs for the older runs, 27 for the current ones; each starts with its command); `lab/` (logs and configuration files of the programs of that run); `captures/` (5 pcap files, git-ignored) |
| `runs/check-run/` | a separate check run of the first version (commit `3692621`, uncommitted changes), same files |
| `runs/break-<name>/verdicts.txt` | the seven breakages (`break-ipv6-leak` also has `raw/`) |
| `runs/cold-starts.txt`, `runs/clean-cold-starts.txt`, `runs/clean2-cold-starts.txt`, `runs/breakages.txt` | the commands' console output: namespace list before and after, exit codes |

Captures: `plain-wan.pcap` (client eth0, from before the start), `plain-tun0.pcap`,
`plain-wan-no-vpn.pcap` (the control), `mtls-wan.pcap`, `revoked-wan.pcap`. Open one with
`wireshark -r <file> -d tcp.port==8443,tls`. They contain no key and cannot be decrypted: the key
logs of the run are deleted. For a screenshot with decrypted handshake, start the client by hand with
`--keylog <file>` in a private directory (`umask 077`), capture, and delete the file afterwards.

## Not covered

- **Two machines.** Everything here is one kernel and veth links. T23 repeats it between the VMs; the
  script itself is lab-only (it builds the namespaces and starts both programs).
- The limit "a revoked certificate does not end a session that is open" (D14, F3): V4 shows the refusal
  at a new login only.
- Other cipher suites or groups than the OpenSSL defaults: the check says what was negotiated, not
  what could be.
- Only zlib is unpacked for CompressedCertificate; a client that chooses zstd or brotli makes V3.3
  FAIL with a message that says so (not seen; the server offers zlib and zstd, the client chose zlib).
- The "tunnel bypassed by a route" breakage uses a bound socket instead of a route (see above).
- V2.3 uses the accepted limit F1 (plaintext after the client has ended) as its positive control. If F1
  is ever fixed by a kill switch, V2.3 turns FAIL with the route and marker numbers; then the control
  has to move to another plaintext path, for example the same marker to the server's WAN address as in
  `tests/integration/test_encryption.py`.
- Wireshark itself (the GUI): only tshark was used. The screenshots for Presentation II are still to
  be made.

## Safety of the run

The key logs and the PKI are in a directory made by `mkdtemp` (mode 0700) outside the repository,
the key logs are created with mode 0600 before the client (root) appends to them, only the number of
their lines is ever printed, and the directory is removed in a `finally`, also after Ctrl+C and
SIGTERM (checked with the final script by killing runs at 5 s and at 12.2 s: the lab is gone, the key
log is deleted, no process is left). After SIGKILL nothing can clean up (checked at 12.2 s): the four
namespaces and the directory with the key log stay. The next run removes the namespaces in its cold
start and prints a WARNING that names the directory; delete that by hand with `rm -rf`.
No file of these runs contains key material (searched for `PRIVATE KEY`, `CLIENT_RANDOM` and
`TRAFFIC_SECRET`). The pattern `*keylog*` of `.gitignore` also matches file and directory names, so
none of the evidence files has `keylog` in its name (`no-key-log`, `v4-alert-with-key-log.txt`).

How the three runs were compared (`norm` removes what differs by nature):

```
cd evidence/2026-12-21-t19-captures/runs
norm() { sed -E 's/^date .*/date X/; s/[0-9A-F]{2}(:[0-9A-F]{2}){7}\.\.\./FP.../; s/198\.51\.100\.2:[0-9]+/198.51.100.2:PORT/; s/\([0-9]+ s\)/(N s)/; s#kept in .*#kept in X#; s/1797[0-9]{6}\.[0-9]+/T/' "$1"; }
for i in 2 3; do diff <(norm run1/verdicts.txt) <(norm run$i/verdicts.txt) && echo "run$i identical"; done
for i in 2 3; do diff <(norm clean-run1/verdicts.txt) <(norm clean-run$i/verdicts.txt) && echo "clean-run$i identical"; done
diff <(norm run1/verdicts.txt) <(norm clean-run1/verdicts.txt)    # only the commit line differs
for i in 2 3; do diff <(norm clean2-run1/verdicts.txt) <(norm clean2-run$i/verdicts.txt) && echo "clean2-run$i identical"; done
diff <(norm clean-run1/verdicts.txt) <(norm clean2-run1/verdicts.txt)    # the script of T20b against the one before
```

Printed on 2026-12-21: `run2 identical`, `run3 identical`, `clean-run2 identical`, `clean-run3 identical`, and for
the fifth command one difference, line 3 (`commit  3692621, UNCOMMITTED changes in ...` against
`commit  a56ecec, tree clean`). For the current script: `clean2-run3 identical` to `clean2-run1`;
`clean2-run2` differs in line 22 only, the V2.2 line, in the number of ICMPv6 frames (8 against 6). The last
command shows line 3 (the commit, `4b2c572`), line 18 (V1.5, the new text), line 22 (V2.2, with the IPv6
part) and two added lines under V2.2 that name the two new tshark commands (`ipv6 && !icmpv6`, `icmpv6`).
