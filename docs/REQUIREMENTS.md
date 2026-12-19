# Requirements from phase 1

Digest of the three source documents in `docs/phase1/`. Where this file and a source disagree, the source wins; where the sources are silent or contradict each other, `docs/DECISIONS.md` wins.

Sources: **B** = `opis-projektow.pdf` (lecturer's brief), **S** = `specyfikacja-draft2.pdf`, **P** = `prezentacja-1.pdf` (slide number).

## What has to exist

| ID | Requirement | Source |
| :- | :- | :- |
| R1 | A VPN client that uses TLS, written in a chosen programming language | B topic 7 |
| R2 | Linux, Python, libraries `ssl`, `socket` and `pytun` | S 3.1, P17 |
| R3 | The client ("Client Proxy") connects to the VPN server over a TCP socket secured with TLS | S 2, P15 |
| R4 | Mutual authentication (mTLS); the client certificate is passed when the application starts | S 2, P12, P17 |
| R5 | The client creates a TUN interface and changes the routing table | S 2, P15, P17 |
| R6 | Packets flow both ways between TUN and the TLS socket | S 2, P15, P17 |
| R7 | Split tunnel: only traffic for the VPN network goes to `tun0`; the default route stays on the physical interface | P16 |
| R8 | `10.10.10.0/24` is on-link on `tun0` | P16 |
| R9 | TLS 1.3 handshake; chain of trust Root CA, Intermediate CA, leaf certificate | P8 to P11 |
| R10 | Tests with Wireshark show that the handshake succeeds and that packets to the VPN network are encrypted | S 3.1, P18 |
| R11 | Analysis of correctness **and performance** of the result | B project scope |

## What is graded

| Deliverable | Points | Content the brief asks for |
| :- | :- | :- |
| Application | 20 | Live demonstration with the lecturer, plus source code handed in |
| Presentation II (15 min) | 10 | Results, possible uses of the solution, difficulties met during the work |
| Technical documentation | 5 | Full specification and a description of the results |

To pass: at least 13 points from both presentations together, and at least 13 from documentation plus application together.

Dates: Presentation II on 12 January (part 1) or 19 January (part 2), final report by 26 January. The year is 2027.

## Gaps and contradictions to resolve

| ID | Finding | Consequence |
| :- | :- | :- |
| G1 | Only the client is specified. The server is an empty box in the diagram, with no TUN, forwarding or software named | Decide what runs on the server; nothing can be demonstrated without it |
| G2 | `10.10.10.0/24` is called "the network we want to access", yet it is on-link on `tun0`. It is unclear whether it is the tunnel subnet or a LAN behind the server | Decide the addressing |
| G3 | Performance analysis is required (R11), but the phase 1 test plan covers only Wireshark | Add performance tests |
| G4 | S 2 says the proxy passes "encrypted packets from the TUN interface to the TLS socket". Packets read from TUN are plaintext; TLS encrypts them | Correct it in the final specification |
| G5 | P18 expects Wireshark to confirm the handshake. In TLS 1.3 certificates are encrypted, so mTLS is invisible without exported session keys | Plan a debug-only key log for the demo |
| G6 | P9 describes key agreement as ECDHE. OpenSSL 3.5 negotiates the hybrid X25519MLKEM768 by default | Check on the VM, then describe what is really used |
| G7 | P13 says stunnel wraps any protocol. It wraps TCP streams only | Correct it if the statement is reused |
| G8 | Error handling, reconnecting, revocation and installation are not mentioned | Decide the scope |
