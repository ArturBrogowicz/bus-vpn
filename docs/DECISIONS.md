# Decisions

Result of the kickoff meeting on 2026-12-19, extended during the work. Binding for the implementation. Where this file and phase 1 disagree, this file wins and the final specification explains the change.

"Authors" means a choice made by the authors. "(design)" marks a technical choice made while planning and confirmed by the authors, "(implementation)" one that came up while coding. Requirement and gap numbers refer to `docs/REQUIREMENTS.md`.

## Scope

| ID | Decision | Reason | By | Settles |
| :- | :- | :- | :- | :- |
| D01 | The server is our own minimal Python program. It shares the framing and TLS code with the client | Full control over mTLS and the demo; every line can be explained; no extra moving part | Authors | G1, R3 |
| D02 | The client reaches a private LAN behind the server. Tunnel subnet `10.10.10.0/24` (server `.1`, client `.2`), LAN `10.10.20.0/24`. Split tunnel: the default route never changes | Keeps the routing table of slide 16 and adds the network that makes a remote-access VPN useful | Authors | G2, R5, R7, R8 |
| D03 | One active client at a time. State is kept per session object, so that more clients can follow without a rewrite | Shortest way to a working tunnel | Authors | R6 |
| D04 | Scope is the core plus robustness: clean shutdown, reconnect, dead peer detection, limits, negative certificate tests, revocation, measurements | Covers the required analysis of correctness and performance without extras that threaten the date | Authors | G8, R11 |
| D05 | A second connection while a session is active: the same identity replaces the old session, any other identity is refused with a clear "busy" reason | After a network cut the client must get back in without waiting for the server to notice the dead session | Authors (design) | D03, G8 |
| D29 | IPv4 only, inside the tunnel and for the connection between client and server. Anything else read from `tun0` or received in a DATA frame is dropped and counted under one reason, "not IPv4" | The authors confirmed on 2026-12-19 that IPv6 is not needed. The kernel sends IPv6 packets into `tun0` on its own, so they have to be dropped on purpose | Authors | R6 |

## Environment

| ID | Decision | Reason | By | Settles |
| :- | :- | :- | :- | :- |
| D06 | The final demo runs between two VirtualBox VMs: this one is the server, the second one is the client. The second VM exists; its network still has to be configured | Wireshark shows real traffic between two machines | Authors | R10 |
| D07 | The VMs are connected through a second network card in a host-only network with static addresses. The bridged card `enp0s3`, which carries SSH, stays untouched | Independent of the network at the university | Authors | R10 |
| D08 | In the demo the private LAN is a network namespace with a small web service on the server VM, not a third VM | Same routing and forwarding as a real LAN, less RAM and one machine less that can fail | Authors (design) | G2 |
| D09 | Debian packages may be installed and root may be used inside the namespace lab without a separate approval. Every change to sysctl, nftables, systemd or network cards of the real system is approved separately by the owner of the VM | Work does not stall, SSH stays safe | Authors | - |
| D10 | A current VM snapshot exists (confirmed on 2026-12-19) | Only complete undo; condition for M1 | Authors | - |

## Security

| ID | Decision | Reason | By | Settles |
| :- | :- | :- | :- | :- |
| D11 | PKI: Root CA, Intermediate CA, leaf certificates. Both sides trust only the root; the peer sends leaf plus intermediate | As on slides 8 to 11 | Authors | R9 |
| D12 | Access needs a valid client certificate that is not on the CRL. There is **no list of allowed clients** (an allow-list was considered) | Less configuration | Authors | R4, G8 |
| D13 | Consequences of D12: issuing a certificate is the access decision. The CA keys stay on this VM in the author's account; the VPN service runs under its own account and cannot read them; the Root CA key is additionally encrypted with a passphrase. The server accepts only certificates with the `clientAuth` purpose. The CRL is the only way to lock a client out, so a missing or expired CRL refuses everyone | Without a list these checks carry the whole access control. Live revocation in the demo needs the intermediate key and there is no third machine. The documentation states that a real deployment keeps the CA on a separate machine | Authors (design), changed on 2026-12-19 | R4, G8 |
| D14 | The server reads the CRL again for every new connection. Revocation therefore works at the next connection without a restart. A session that is already open is not cut; this is documented as a limitation | Simple to explain and to show live | Authors (design) | G8 |
| D15 | TLS 1.3 only | As promised in phase 1; both ends are ours, so there is nothing to be compatible with | Authors | R9 |
| D16 | Key exchange stays at the OpenSSL default. Verified on this VM on 2026-12-19: OpenSSL 3.5.10 negotiates the hybrid group X25519MLKEM768 with TLS_AES_256_GCM_SHA384. Documents describe this, not plain ECDHE as on slide 9 | Correct and a good point for the presentation (post-quantum key agreement) | Authors (design) | G6 |
| D17 | Client key file: mode 0600 is enforced at start, an encrypted key with a passphrase is supported but optional | Reconnect and demo run without a prompt | Authors | R4 |
| D18 | TLS session keys can be written to a file only behind an explicit debug option that prints a warning. Used for the Wireshark part of the demo with lab traffic, deleted afterwards | In TLS 1.3 certificates are encrypted, so mTLS is otherwise invisible in a capture | Authors (design) | G5, R10 |
| D28 | The client connects to a configured address, and the certificate is checked against a separately configured server name, `vpn.bus.lab` (DNS entry in the certificate, no IP entry) | One server certificate works in the lab and in the demo, although the addresses differ | Authors (design) | R9 |
| D30 | Packets with IP options are dropped in both directions | A source route option makes the real destination something other than the destination field that we check. Costs nothing but `ping -R` | Authors (implementation) | R6 |
| D31 | The client accepts a tunnel subnet from the server only with a prefix of /16 to /30 | The kernel routes the whole subnet into the tunnel. A prefix of /1 would hijack half of the client's traffic and break the split tunnel | Authors (implementation) | R7 |

## Delivery

| ID | Decision | Reason | By | Settles |
| :- | :- | :- | :- | :- |
| D19 | Command line with a TOML configuration file and readable status output. Certificate and key can also be given as start parameters | Least code outside the topic; slide 17 promises the certificate at start | Authors | R4 |
| D20 | Presentation II is on 2027-01-12. Feature freeze on 2027-01-08 at the latest. Final report due by 2027-01-26 | Course calendar | Authors | - |
| D21 | No work from the authors on 24 to 26 December and 1 January; otherwise they are available at any time | Availability | Authors | - |
| D22 | Documentation in Polish, LaTeX, continuing `docs/spec/main-bus.tex`. Compiled on this VM. The figure `rsc/BUS-Proj-diagram.png` is missing and will be redrawn, because the server is no longer an empty box | Continuity with the phase 1 draft | Authors | G4, G7 |
| D23 | The final documents correct phase 1 where it was wrong: packets from TUN are plaintext and TLS encrypts them (G4); stunnel wraps TCP streams, not any protocol (G7) | The specification has to be right | Authors (design) | G4, G7 |
| D24 | Performance is measured with and without the tunnel: throughput in both directions, latency, setup time, CPU, and throughput under packet loss. Namespace and two-machine results are labelled separately | Required by the brief, absent from the phase 1 test plan | Authors (design) | G3, R11 |
| D25 | Local repository plus a private remote that the user creates. Every push needs the user's consent | Backup outside this VM and access for Paweł | Authors | - |
| D26 | Commit messages describe the technical change only, without co-author lines | Readable history | Authors | - |
| D27 | Artur presents TLS, certificates and mTLS; Paweł presents TUN, routing, frame format and measurements. The demo is done together | Each author explains a closed part | Authors | - |

## Out of scope

- several clients at the same time, address pool, traffic between clients
- routing all traffic through the tunnel, DNS through the tunnel
- IPv6, inside the tunnel and outside (D29)
- TLS 1.2, DTLS or any UDP transport
- stunnel as a product component; it appears only in the text as a comparison
- list of allowed clients, OCSP, automatic certificate renewal, cutting a running session on revocation
- graphical interface or live terminal dashboard
- systems other than Linux

## Accepted findings

None yet. Security review findings that are accepted instead of fixed are listed here with a reason.
