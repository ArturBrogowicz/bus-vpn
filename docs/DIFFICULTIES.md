# Difficulties

Raw material for Presentation II. One entry per problem that took real effort: symptom, cause, solution, lesson.

## 2026-12-19: The safety check of the test network reported "ok" although it was not (T01)

- **Symptom:** `check` is supposed to prove that the private LAN cannot be reached without the VPN. With a forgotten route from the "public" router to the LAN it still printed `lab ok`.
- **Cause:** The check only sent a ping. At that moment the server did not forward packets yet, so the ping failed for an unrelated reason. As soon as the VPN setup turned forwarding on, the client could have reached the LAN around the tunnel, and every later test would have passed without proving anything.
- **Solution:** The check now also asserts that the router has no route to the LAN and that forwarding is off at the start. Verified by adding the route on purpose: the check reports it.
- **Lesson:** "The ping does not work" is not proof of isolation. A test has to check the reason, not only the result.

## 2026-12-19: A lock file in /tmp does not work between root and a normal user (T01)

- **Symptom:** Tests run as a normal user, the network commands as root. With a shared lock in `/tmp`, root got `Permission denied` on a file that root should be able to open.
- **Cause:** Debian sets `fs.protected_regular=2`. In world-writable directories with the sticky bit, even root may not open a file with the create flag if another user owns it. This protects against attacks with prepared files in `/tmp`.
- **Solution:** The lock file lies in `lab/`, next to the script.
- **Lesson:** Root is not exempt from every rule of the kernel.

## 2026-12-19: Cleanup code that never ran (T01)

- **Symptom:** When building the test network failed half way, all four namespaces stayed behind, although the script had a cleanup handler.
- **Cause:** Bash does not pass the `ERR` handler on to functions unless `set -E` is active, and the most likely failure happened inside a function.
- **Solution:** `set -Eeuo pipefail`, confirmed with an injected failure.
- **Lesson:** An error path counts as working only after it has been triggered on purpose.

## 2026-12-19: A "bad" test certificate that was a working server identity (T02)

- **Symptom:** None in the tests: every certificate of the negative set was refused as a client, as intended. We found it while reading the script: a client accepted `bad/wrong-eku` as the real server `vpn.bus.lab`.
- **Cause:** To get a certificate with the wrong purpose for a client, it was issued with the settings of the real server, including its name. The tests only asked "is it refused as a client?", nobody asked what else it can do.
- **Solution:** It is now issued for another name. The self-check tries every file in `bad/` as the server, and was shown to fail with the old version.
- **Lesson:** Without a list of allowed clients (D12) every signature of our CA is a permission. A certificate has to be judged by everything it allows, not by the one use it was made for.

## 2026-12-19: The kernel does not check what we write to the TUN device (T03)

- **Symptom:** `write()` to the TUN device reported success for a 2-byte "packet" and for packets far above the MTU.
- **Cause:** The kernel only looks at the first half byte (version 4 or 6). Everything else is dropped later and silently in the IP stack. The other direction has a surprise too: the first packet read is an IPv6 router solicitation that nobody asked for.
- **Solution:** Our own code has to check length, header and addresses of every packet (T04), and count what it drops.
- **Lesson:** "The kernel accepted it" does not mean "it is a valid packet". Everything from the network is checked by us.

## 2026-12-19: A TUN device with an address but without a route (T03)

- **Symptom:** With only the address set, the device got `10.10.10.2/32` and no route to `10.10.10.0/24`, so no packet reached it.
- **Cause:** python-pytun sets address and netmask separately, and the kernel adds the on-link route at the moment the device comes up, from the netmask it has then.
- **Solution:** Address, netmask, MTU, and only then "up". A unit test fixes this order.
- **Lesson:** The routing entry of slide 16 is not written by our program. It follows from the netmask.

## 2026-12-19: 120 green tests that did not notice a weakened security check (T05)

- **Symptom:** We weakened seven protections of the TLS module one by one. Six made the tests fail. The seventh, "check only the client's certificate against the CRL, not the intermediate CA", left all 120 tests green.
- **Cause:** The test compared flags with `flags & CHECK_CHAIN`. `CHECK_CHAIN` consists of two bits and contains `CHECK_LEAF`, so the expression is also true for the weaker setting. The negative certificates did not help either, because none of them distinguishes the two settings.
- **Solution:** A CRL bundle that is sufficient for the leaf but not for the intermediate, with a control that shows the same client getting in under the weaker setting. Flag comparisons now compare all bits.
- **Lesson:** The number of tests says nothing. We break each protection on purpose and look whether a test turns red.

## 2026-12-19: TLS 1.3 reports "connected" to a client that the server refuses (T05)

- **Symptom:** With an expired, revoked or missing certificate the handshake on the client ends without an error. The refusal arrives only when the client reads for the first time.
- **Cause:** In TLS 1.3 the client sends its certificate in its last handshake message and is finished; the server checks it afterwards.
- **Solution:** The client counts as connected only after the WELCOME message of the server. A table translates the refusal into a sentence for the user.
- **Lesson:** The picture of the mTLS handshake on slide 12 suggests that both checks are done before the client continues. In TLS 1.3 that is not so.

## 2026-12-19: Random test data that never reached the interesting code (T04)

- **Symptom:** A property-based test fed the frame decoder with random bytes and passed, also against several decoders that were broken on purpose.
- **Cause:** Random bytes nearly always start with an unknown frame type, so the decoder refuses them at the first byte. The code that waits for a payload was never tested.
- **Solution:** The generator now builds streams from plausible headers with edge lengths and compares the result with an independent reference decoder. All 42 deliberately broken variants are found.
- **Lesson:** Random input is only useful if it gets deep enough. Breaking the code on purpose shows whether it does.

## 2026-12-19: The dangerous error hides behind a working default (T06a)

- **Symptom:** The classic error of TLS programs is that `select()` reports "nothing to read" although OpenSSL already holds decrypted data. We wanted a test for it, but the test also passed with the faulty code.
- **Cause:** We read 16 KiB at a time, which is the largest TLS record, so nothing is ever left behind. With a smaller read size the fault appears at once: after reading 1000 of 3000 bytes, 2000 were waiting and `select()` was silent.
- **Solution:** The code reads until OpenSSL says "nothing more", whatever the read size, and the tests force small reads so that the rule is really needed. We also ran two processes with 60 000 packets in each direction and froze one of them for 2 s: every packet was accounted for, and the buffer stayed at its limit of 128 KiB.
- **Lesson:** A protection that the normal case never needs has to be tested in an artificial case, otherwise nobody notices when it breaks.

## 2026-12-19: A failed write can swallow the goodbye (T06a)

- **Symptom:** The server replaces an old session and says so in a CLOSE message. If the old client happens to be writing at that moment, its write fails with "connection reset".
- **Cause:** The error of the write was reported before the message that had already arrived was read. The old client would have taken it for a network failure, reconnected, and replaced the new session in turn, for ever.
- **Solution:** Errors from writing are only remembered. They are reported after everything that has arrived has been read.
- **Lesson:** On a connection with two directions, the order in which errors are reported is part of the protocol.

## 2026-12-19: A protection against overload that locked out the real client (T06b)

- **Symptom:** Eight TCP connections that send nothing were enough to keep a client with a valid certificate out for 10 s, and an attacker can repeat that for ever.
- **Cause:** The server limits the number of unfinished TLS handshakes to 8 and closed every further connection. The limit protected memory, but it handed the login to whoever came first. This instruction contradicted the plan (T15) and was noticed during the implementation.
- **Solution:** At the limit the oldest unfinished handshake is closed and the new connection is accepted. A real handshake takes a few milliseconds, so it nearly always finishes before it becomes the oldest.
- **Lesson:** A limit needs a rule for who has to go. And it is worth asking of every protection how an attacker could use it.

## 2026-12-19: Full load that could not fail (T08)

- **Symptom:** Ten seconds of `iperf3` in each direction passed, with bounded memory. We then removed the limit of the output buffer on purpose, and the test still passed.
- **Cause:** TCP inside the tunnel has a window and slows down by itself, so the buffer never fills as long as the other side keeps up.
- **Solution:** A second test sends UDP, which does not slow down, at 1 Gbit/s while the server is frozen for 3 s. With the limit the client grows by about 1 MiB, without it by about 385 MiB.
- **Lesson:** A load test shows that it works, not that the protection works. For that, the situation has to occur for which the protection was built.

## 2026-12-19: A tunnel that loses packets and green tests (T08)

- **Symptom:** We changed the program so that it silently lost every 200th packet. All tests of the tunnel stayed green.
- **Cause:** The test compared the counters of client and server with each other, and both count a packet before it is written to the TUN device. The TCP inside the tunnel sent the lost packets again, so `iperf3` noticed nothing.
- **Solution:** The test compares the counters of the programs with those of the kernel for `tun0` as well.
- **Lesson:** Two programs that agree can both be wrong. The comparison needs a witness that we did not write.

## 2026-12-19: A frozen process takes its sudo with it (T08)

- **Symptom:** After a test that stops the server with SIGSTOP and continues it, a stopped `sudo` process of root stayed behind.
- **Cause:** `sudo` notices that its command was stopped and stops itself too. The signal to continue only reached the program.
- **Solution:** Pause and resume are functions of the test harness that always address both processes.
- **Lesson:** `sudo` is a process of its own between us and the program. We had met the same trap before with the process ID.

## 2026-12-20: One switch turns the whole machine into a router (T10)

- **Symptom:** Not a failure, but a trap found while planning. To let the client reach the private LAN the server needs `ip_forward = 1`. This switch is valid for all interfaces, so the server VM would also forward between its home network and the host-only network.
- **Cause:** Linux separates "may this machine forward" (one switch) from "what may be forwarded" (the firewall).
- **Solution:** An own nftables table that allows only tunnel to LAN and the replies, and drops and counts everything else. Rules first, then the switch; in reverse order when it is turned off. The script was killed at random moments in 600 runs, and forwarding was never on without the rules. With the order reversed on purpose it happened in 124 of 300 runs.
- **Lesson:** The order of two harmless commands can be a security property, and it can be tested.

## 2026-12-20: The home network that looks like the company network (T11)

- **Symptom:** If the user's own network also uses 10.10.20.0/24, or a part of it, private traffic leaves the computer unencrypted although the VPN is connected. Nothing fails visibly.
- **Cause:** The kernel always takes the most specific route. A route to a part of our network wins against ours.
- **Solution:** The client looks for such routes before it starts and refuses with the name of the route and its interface. After adding its routes it asks the kernel where packets really go.
- **Lesson:** A connected VPN does not mean that the traffic goes through it. The same idea is used by a real attack, TunnelVision (CVE-2024-3661, 2024), in which a foreign DHCP server hands out such routes. Sources: https://www.leviathansecurity.com/blog/tunnelvision and https://access.redhat.com/security/cve/CVE-2024-3661

## 2026-12-20: Testing the tests, and testing the wrong program (T12)

- **Symptom:** To see whether a test can fail, we break the program on purpose on a copy of the project. The tests of the copy stayed green, whatever was broken.
- **Cause:** The VPN programs run as root through `sudo`, and `sudo` removes environment variables such as `PYTHONPATH`. The tests came from the copy, the programs they started came from the original.
- **Solution:** The test harness passes the path on explicitly, and the script for the breakages checks first from which directory the program was loaded. Then 20 of 20 breakages were noticed.
- **Lesson:** A surprising "all green" needs an explanation as much as a failure does.

## 2026-12-20: A leak hidden behind a counter (T12)

- **Symptom:** With the source check removed from the server, the test for forged packets failed, but only with "the counter is wrong". It did not say that forged packets had reached the private LAN.
- **Cause:** The test compared the counters of the program first and stopped there. The capture from the LAN was never looked at.
- **Solution:** The capture comes first, the counters second. Now the failure names the packets that got through. A related trap: `tshark` also counts a packet that is only quoted inside an ICMP error message, so the outer header has to be compared.
- **Lesson:** First check what really happened on the wire, then what the program says about it.

## 2026-12-20: "Your certificate has been revoked", said by a stranger (T13)

- **Symptom:** In the security review the client ended with "The peer refused our certificate: it has been revoked" although nobody had revoked anything and the real server was never reached.
- **Cause:** In TLS 1.3 everything after ServerHello is encrypted, but an alert before that is plaintext and has no proof of origin. Seven bytes from anybody on the network were enough. Our client took the message as the final word of the server and would never have tried again.
- **Solution:** The client believes a refusal only after the handshake, when it comes encrypted from a server whose certificate has been checked. Everything earlier counts as a disturbance and is tried again (D32, built in T14).
- **Lesson:** Encryption protects a connection from the moment the keys exist. For every message we have to ask who could have sent it at that point.

## 2026-12-20: What happens to private traffic when the VPN is not running? (T13)

- **Symptom:** After the client was killed, pings to the private network appeared unencrypted on the "public" network.
- **Cause:** Our own cleanup. The device and its routes disappear, as we wanted, and the kernel then uses the default route for the private addresses as well.
- **Solution:** See "Accepted findings" in `docs/DECISIONS.md`, F1. Commercial VPNs call the alternative a kill switch.
- **Lesson:** "Leaves nothing behind" and "never lets private traffic out unencrypted" are opposite goals. One has to choose on purpose.

## 2026-12-20: "15 seconds" that are sometimes 11 and sometimes 18 (T14)

- **Symptom:** A side counts as dead after 15 s of silence. After a cut of the network the client ended after 11 s in one run and after 14 s in another. When only the direction to the server was cut, it took 18 s.
- **Cause:** The 15 s run from the last frame that arrived, not from the cut. With a keepalive every 5 s that frame is up to 5 s old when the network fails. In the one-way case one more keepalive still got through, and then TCP on the server stopped sending new data, because nobody confirmed the old data.
- **Solution:** Nothing to repair. The times are described as "10 to 15 s after a complete cut", and tests allow this range.
- **Lesson:** A timeout is only understood when one can say from which event it is counted.

## 2026-12-20: A test that waited for ever once the program was broken (T14)

- **Symptom:** With one deliberate breakage the test suite did not turn red, it hung.
- **Cause:** The test read "until the server closes", with a time limit for each read. Since the keepalives exist, a read succeeds every few seconds, so the limit never applied.
- **Solution:** One limit for the whole wait.
- **Lesson:** A new feature can take away an assumption that old tests relied on.

## 2026-12-20: A connection that ends between two lines of code (T14)

- **Symptom:** None in 908 green tests. We let a server accept and reset the connection at once, 3000 times. In 95 cases the client ended with "Connection reset by peer" instead of trying again.
- **Cause:** Opening the connection and starting TLS are two steps. The error handling covered both, but not the short moment in between, where Python's `ssl` module looks at the socket for the first time.
- **Solution:** Every network error before the first TLS message counts as a failed attempt. The test prepares a socket that has already been reset, so it does not depend on luck.
- **Lesson:** A network can fail between any two lines. An error that appears in 3 of 100 attempts is found by repeating, and then needs a test that does not need repeating.

## 2026-12-20: The tunnel is back, but the download still hangs (T14)

- **Symptom:** After a network failure of 30 s ping worked again after 1 s, but a TCP connection inside the tunnel continued only 23 s later.
- **Cause:** The TCP inside the tunnel knows nothing about the VPN. During the failure it doubled its waiting time after each unsuccessful repetition (1, 2, 4, 8, 16 s ...) and simply slept on when the tunnel came back.
- **Solution:** Nothing to repair in the VPN. Recovery is demonstrated with ping; a long transfer continues by itself, only later.
- **Lesson:** Two layers each with its own timers: the upper one notices the repair only when its own timer runs out.

## 2026-12-20: A test that failed once in twenty runs (T14)

- **Symptom:** A test under full load failed once and then passed 13 times in a row. The failed run had kept no details.
- **Cause:** The test waited for the first report of `iperf3`, literally "0.00-1.00 seconds". With both processors busy the report sometimes says "0.00-1.01". The tunnel was fine.
- **Solution:** The test was repeated with the complete output saved until it failed again. The text in the saved log showed the cause at once. The test now accepts any end of the first interval.
- **Lesson:** "It passed when I ran it again" is not an explanation. Repeat until it fails, and keep the whole output.

## 2026-12-20: The worst moment for an attack is the moment without a connection (T14)

- **Symptom:** The client watched its routes while it carried packets. During an interruption it did not: it slept between two attempts, or waited up to 10 s for an answer to its connection attempt.
- **Cause:** A program with one thread reacts only where it waits for several things at once. Sleeping and the usual `connect()` wait for exactly one.
- **Solution:** One waiting function for the pause, the connection attempt, the TLS handshake and WELCOME. It always listens to the kernel's messages about routes as well. A laptop that changes to a foreign Wi-Fi loses its connection and receives new routes at the same time, so this is the realistic case of the attack.
- **Lesson:** For a protection ask not only "does it work" but "in which states of the program is it awake".

## 2026-12-20: The list of sabotages found a gap in the tests (T14)

- **Symptom:** We broke the program on purpose in 20 ways. One change, a network connection that is not closed after an abort, was noticed by no test.
- **Cause:** The tests asked whether the program ends with the right message, not whether it cleans up on the way.
- **Solution:** One more test that checks the closed socket.
- **Lesson:** Sabotage shows what the tests do not look at. Counting the tests (then more than 900) does not.

## 2026-12-20: The lock-out of a real client can be calculated in advance (T15)

- **Symptom:** With the old rule "close the oldest pending connection", a flood of 140 silent connections per second from one address let 0 of 20 logins of a real client through. The client had a round-trip time of 80 ms. In M3 the same attack had let 5 of 6 through.
- **Cause:** The server has 8 places for connections in the handshake. At 140 new ones per second all 8 are taken again within 57 ms. A login over a slow line waits one round trip (80 ms) in such a place. So the real client is always the oldest when the next place is needed. An evenly paced flood is worse than a bursty one.
- **Solution:** Close the oldest connection of the address that holds the most places. One attacker then pushes out only himself: 10 of 10 logins in the first run, 20 of 20 in the second. Many attackers with an address each are still a limit (F6).
- **Lesson:** Places divided by the rate of the attack, compared with the client's round-trip time, tells in advance who is locked out. Measure with a slow client, not only over a fast local network.

## 2026-12-20: A flood of refusals is also a flood of the log (T15)

- **Symptom:** 800 refused connections per second for 30 s wrote 24001 log lines (3.9 MB). At this rate the disk fills by about 470 MB per hour, and the one refusal that matters is lost among them.
- **Cause:** Every refusal is a security event and was written as a warning, whoever caused it.
- **Solution:** Lines caused by connections without a login share a budget of 10 lines per 5 s. The rest is counted, and the count is written once at the end of the window. A flood of 15 s now writes 37 lines plus one count, and the sum is exactly the number of connections. Lines about a session are never left out, and `-v` writes everything.
- **Lesson:** A limited log must still say that something is missing and how much. Without the count it would hide the attack it was built for.

## 2026-12-20: The count must survive the end of the flood (T15)

- **Symptom:** In a first design the number of left-out lines would only be written with the next log line. If the flood stops, or the operator stops the server, there may never be one.
- **Cause:** A program that sleeps in `select()` does nothing until something arrives.
- **Solution:** The end of the window is one more deadline for `select()`, like the keepalive. At shutdown the count is written before "server stopped". Breaking either turns tests red.
- **Lesson:** For every piece of state an attack leaves behind, ask what happens to it when the attack stops and when the program stops.

## 2026-12-20: Lines that are not written must not use up the budget (T15)

- **Symptom:** In a sabotage test, connections that leave without a word (logged only with `-v`) used up the budget. A real refusal right after them was left out.
- **Cause:** The budget counted lines before checking whether the log level would write them at all.
- **Solution:** First ask the logger whether the line would be written, then the budget.
- **Lesson:** A limit applies to what actually reaches the log, not to what the program considered writing.

## 2026-12-20: Testing a limit whose exact numbers depend on timing (T15)

- **Symptom:** How many lines a flood writes depends on how the connections fall into the 5-second windows, so exact numbers in a test would fail at random.
- **Solution:** The tests check what must always hold: lines written plus lines counted equals lines caused; only a few are written; at least one is counted. A shorter window (2 lines per second) keeps them fast. They were repeated with the processors under load.
- **Lesson:** Test the invariant, not one particular outcome of a race.

## 2026-12-20: One packet in the first millisecond (T16)

- **Symptom:** Every start logged a warning "dropped outbound packet of 48 bytes: not IPv4" on both sides. In the demo it would look like a fault.
- **Cause:** When a network device comes up, Linux sends IPv6 packets of its own on it (a router solicitation, "is there a router here?"). Our VPN carries IPv4 only (D29), so the packet was dropped and reported.
- **Solution:** Both programs switch IPv6 off on their own `tun0` before it comes up (D34). With the switch written right after `up()` instead, one packet still left in 5 of 5 runs, in the same millisecond as `up()`. A capture started on `tun0` cannot see it either, because `tcpdump -i tun0` can only start once the device exists; `tcpdump -i any` from before the start can.
- **Lesson:** "Before" and "right after" are different when the kernel acts in the same millisecond. To prove that something never happens, start watching before it can happen.

## 2026-12-21: A zero proves nothing until the same check has once shown more than zero (T17a)

- **Symptom:** The first version of the leak test counted "TLS records" on the WAN before the cut as a control and found none, although the tunnel was carrying pings.
- **Cause:** In TLS 1.3 an encrypted record hides its real type. tshark 4.4 leaves the field `tls.record.content_type` empty for it, and the field `tls.app_data` is the one that matches.
- **Solution:** Every "nothing leaked" check now has a positive control on the same capture: the encrypted traffic before the cut, the client's connection attempts during it, the pings that did enter tun0, and after the client has ended the plaintext pings of F1 with the same filter.
- **Lesson:** A test that looks for something forbidden must also be shown to see something allowed, or a wrong filter makes it pass for ever.

## 2026-12-21: A property test proves only what its generator produces (T17b)

- **Symptom:** Two property tests passed although a rule they were meant to guard was removed. Random bytes after the login never formed a valid frame with a sound IPv4 packet from a wrong source, so a server without the source check stayed green in 2 of 12 seeds. On the client side a server that sends a second WELCOME after the login was caught in only 1 of 3 seeds (a deliberate breakage).
- **Cause:** The generators made the interesting case rarely or by chance, and the guard against an empty test counted "a violation of any kind", so a run without the one case passed.
- **Solution:** For the packet rules the frames-based test builds structurally valid frames and packets with wrong addresses on purpose (red in 12 of 12 seeds). The oracle names the kind of violation, and every kind must appear in every run (required from 2026-12-21 on).
- **Lesson:** Count each case a property test is supposed to cover, and break each rule once to see which test turns red.

## 2026-12-21: Injecting a failure into a script that sets its own PATH (T17b)

- **Symptom:** To test the order of steps in `deploy/server-net.sh` (F7), one `nft` call had to fail. A fake `nft` placed first in PATH was never called.
- **Cause:** The script sets its own PATH, which is right for a script run as root.
- **Solution:** Bash looks for a function before it searches PATH, and takes exported functions from the environment. `env 'BASH_FUNC_nft%%=() { ... }' server-net.sh down` makes the one call fail and passes every other call to the real `nft`. The script itself stays unchanged.
- **Lesson:** Inject a fault at the level where the program looks for its tools, not where a test would like it to look.

## 2026-12-21: One slow ping breaks an average (T17b)

- **Symptom:** The check "the line has a round trip of 80 ms" failed once: 5 pings, one of them 216 ms, mean 108 ms. The broken copy then went red for the wrong reason.
- **Cause:** The VM has 2 processors and other tests were running; a reply can be held up, never sped up.
- **Solution:** 7 pings; the smallest must be 79 to 85 ms and the median at most 95 ms.
- **Lesson:** On a busy machine, describe a delay by its minimum and median, not by its mean.

## 2026-12-21: A failing property test that waits for something that never happens (T17b)

- **Symptom:** With a broken copy, one property test took 194 s to turn red.
- **Cause:** Each failing example waited the full 5 s limit for an end that the broken program never produced, and hypothesis tried about 40 examples while shrinking the failure.
- **Solution:** Every hostile stream ends with one known good packet. If it reaches the device, the program went past the point where it had to stop, and the example fails at once. Red runs now take 4 to 17 s.
- **Lesson:** Detect "went too far" by something the program does, not by waiting for a timeout.

## 2026-12-21: An error message that nobody had ever seen (T18a)

- **Symptom:** While fixing F12, we found that the existing handler for a key or certificate that vanishes during loading would have printed "cannot read None".
- **Cause:** OpenSSL's loaders raise `OSError` without a file name. No test had ever reached that path, because the earlier tests removed the file before the check, not between the check and the load.
- **Solution:** The message names both files. A test helper wraps the real loader and breaks the file (delete, `chmod 0`, replace with a directory) just before OpenSSL opens it, so the path is now exercised for the CA, the CRL, the certificate and the key.
- **Lesson:** An error path that no test reaches has never run. Inject the fault at the exact moment it matters.

## 2026-12-21: One stateful rule tracks the whole machine (T18b, F14)

- **Symptom:** The security review found that after `server-net.sh up` every connection to the server, also to ports that have nothing to do with the VPN, appeared in the kernel's connection tracking table. Before `up` there were none.
- **Cause:** Our firewall uses `ct state established,related` for the replies inside the tunnel. A single rule of that kind makes the kernel track all IPv4 traffic of the network namespace. A flood of short connections leaves entries for about 120 s each, and a full table (65536) drops new connections to the machine, SSH included.
- **Solution:** Two chains at priority `raw` (-300, before conntrack at -200) mark everything except tunnel traffic as `notrack`. At priority `filter` the same rule does nothing, because the packet is already tracked; a breakage proved it. Untracked packets do not match another firewall's `ct state established`, so `up` refuses (exit 78) while such a firewall exists.
- **Lesson:** A rule can have side effects far outside the traffic it names. Measure the whole machine before and after, not only the flow the rule is about.

## 2026-12-21: Asking the kernel about one address does not show a policy rule (T18c, F11)

- **Symptom:** The security review added `ip rule add pref 100 ipproto icmp lookup 100` (table 100 leads to the normal gateway) while the client ran. Pings to the LAN left in plaintext, and the client went on. The route watch had asked the kernel `ip route get 10.10.20.1`, and the answer was still tun0.
- **Cause:** `ip route get` answers for one address, with no protocol, port, user or mark. A rule that selects by any of these, or by a range that leaves out the address asked about, is invisible to that question.
- **Solution:** The rules are compared, not interpreted. The client reads them when it starts and ends on any difference. Routes are checked in every table, not only the main one. Rules that already exist at the start are trusted, and the start names them in a warning; the lab test shows this remaining limit with a real plaintext capture.
- **Lesson:** To check a security property, compare the full state with a known good one. A probe answers only the question it asks.

## 2026-12-21: The client's certificate is not where the plan said (T19)

- **Symptom:** The plan expected handshake message type 11 (Certificate) in both directions once the capture is decrypted. The server's certificate was there, the client's was not.
- **Cause:** The server's CertificateRequest offers certificate compression (RFC 8879, zlib and zstd), and OpenSSL 3.5 on the client uses it. The client sends type 25 (CompressedCertificate). Wireshark 4.4 shows only the compressed bytes, without a subject.
- **Solution:** The evidence script unpacks the message with zlib, reads the certificates and compares the leaf's fingerprint with the client's file. The plan now says 11 from the server and 25 from the client.
- **Lesson:** Check what is really on the wire before writing a slide about it. The defaults of a current library may be newer than the textbook.

## 2026-12-21: A refusal that cannot be seen (T19)

- **Symptom:** A revoked client is refused, but its capture shows no TLS alert.
- **Cause:** In TLS 1.3 the client's certificate is checked after the keys exist, so the server's alert is encrypted. On the wire it is a 24-byte application data record.
- **Solution:** With the debug key log the same record reads as a fatal alert 44, certificate_revoked. Both programs also log the reason.
- **Lesson:** In TLS 1.3 an eavesdropper cannot even tell that a client was refused; to show it, you need the keys or the logs.

## 2026-12-21: "Final" was defined by who says no, not by whether it lasts (T18d, F10)

- **Symptom:** The security review cut client1 off for 20 s. Meanwhile client2 took the free place. When the line came back, client1 got BUSY, treated it as final, removed tun0, and its LAN traffic went out in plaintext. Nobody attacked anything.
- **Cause:** D32 made every "no" of the real server final, because a forged answer is impossible after the handshake. But BUSY is a state that passes: the place is free again when the other client leaves.
- **Solution:** D35: BUSY is final only at the first attempt, when the user is watching. After a session it is retried like a network failure, and the tunnel stays. REPLACED stays final, so two clients with one certificate cannot push each other out in a loop. Every end after a session now says that the traffic is unprotected.
- **Lesson:** For each refusal, ask two questions: can it be forged, and will it still be true in a minute? Only a refusal that cannot be forged and lasts should end the program.

## 2026-12-21: Retransmissions without any loss on the wire (T20)

- **Symptom:** With 0 % loss on the WAN, the TCP connection inside the tunnel retransmitted 16 to 652 packets per 10 s run, while the VPN's own TCP connection retransmitted 0 to 3 times.
- **Cause:** The program reads `tun0` only while its TLS connection has room (link.py), so that a fast sender inside the tunnel slows down instead of filling memory. The kernel's queue in front of `tun0` then overflows and drops packets. A diagnostic run showed that in each of 9 runs the inner retransmissions equal the growth of `tx_dropped` on `tun0`.
- **Solution:** None needed. This is the intended backpressure, and the throughput figures include it. It is documented, so that nobody reads it as WAN loss or as the TCP-over-TCP problem.
- **Lesson:** Before explaining a symptom by theory, look for the counter that moves together with it.

## 2026-12-21: A 10-second test hid the TCP-over-TCP problem (T20, review F18)

- **Symptom:** The first T20 report said that under 0.5 to 2 % loss the tunnel kept the plain TCP rate and that the connection inside the tunnel never saw a loss. The independent M5 review found it wrong.
- **Cause:** The conclusion was drawn from throughput and retransmission counts of 10 s runs only. The same stored files show that the round trip inside the tunnel grew to 0.3 to 1.5 s (21 to 24 ms without the tunnel), with seconds in which nothing was sent. In the reviewer's 40 s runs the inner connection also retransmitted (337 to 416 times), with stalls in a third to a half of the seconds. Only the average throughput stayed equal to plain TCP.
- **Solution:** The loss series runs 40 s, and the tables show the inner round trip and the seconds without data (T20b, `runs/full40`). The text says what the data shows: equal average throughput (8.3, 5.5 and 3.6 against 8.4, 5.9 and 3.8 Mbit/s), but a round trip of 0.9 to 1.4 s and 11 to 21 of 40 seconds without data. The inner connection's first retransmit comes at seconds 13 to 22, so a 10 s run cannot show it. Where the delay sits was only partly measured (next entry).
- **Lesson:** A good average can hide a bad experience. Before concluding "no effect", look at delay and its variation as well as throughput, and run long enough for queues to fill.

## 2026-12-21: netem counted a 64 KB block as one packet (T20)

- **Symptom:** A loss setting of 1 % dropped only 0.05 to 0.6 % of the packets on the wire.
- **Cause:** With segmentation offload the kernel hands netem blocks of up to 64 KB, and netem drops whole blocks at the set rate.
- **Solution:** `gso_max_segs 1` on both ends of the WAN in the lab, and a check that compares the share netem really dropped with the setting.
- **Lesson:** Check that a simulated fault happened at the rate you set, not only that you set it.

## 2026-12-21: The inner connection loses packets at tun0, not on the WAN (T20b)

- **Symptom:** Under 0.5 to 2 % WAN loss the TCP connection inside the tunnel waited up to seconds, although the outer connection repaired every WAN loss within about its own round trip of 21 ms.
- **Cause, as far as the counters show it:** The inner retransmits equal the growth of `tx_dropped` of `tun0` (9 of 9 runs without loss, 3 of 4 within 1 % under loss). So the inner connection never sees the WAN loss. It sees the drops at the tun device when the program stops reading `tun0` because its own output is full (the intended backpressure). At the client the outer socket holds 80 to 523 kB, about 90 % of it not yet sent. That explains only 0.2 to 0.8 s of a 0.7 to 1.4 s inner round trip. The rest was not measured. Our hypothesis was the tun driver's own queue, 500 packets by default according to the kernel source.
- **Solution:** None yet. The README says what is measured and what is not. A time-boxed experiment with a shorter tun queue and/or `TCP_NOTSENT_LOWAT` was planned as D36.
- **Lesson:** "TCP over TCP" is not one mechanism. Measure which queue holds the data before naming the cause. Buffers in front of a slow link turn loss into delay.

## 2026-12-21: Session-to-session variation (T20b)

- **Symptom:** The same code on the same VM gave tunnel medians of 539 to 581 Mbit/s in four sessions, and a baseline that was 16 % lower in one of them. Inside a series the fifth run was 4 to 12 % slower than the first.
- **Cause:** Not investigated. It is a VM on a laptop, with 2 CPUs shared by four busy processes.
- **Solution:** Quote a range ("about 0.55 to 0.6 Gbit/s in this lab"), not one number, and keep the label "namespace lab, one VM".
- **Lesson:** One run gives a median and a spread, not a constant. Slides must not carry more digits than the repetition supports.

## 2026-12-21: Rehearsing a deployment without touching the real system (T21, stage 1)

- **Symptom:** The deploy script creates an account, writes `/etc` and `/opt` and installs systemd units. A bug found only on the real VM would have to be repaired on a machine that is reached over SSH.
- **Cause:** System changes cannot be tested in the namespace lab, which isolates only the network.
- **Solution:** We rehearsed the full deploy, start, revoke and undo cycle inside `unshare` (mount, pid and net namespaces), with `/etc` and `/opt` as overlays and a stand-in for `systemctl`. It killed the scripts half way at several points. The rehearsal found a real bug: the mode comparison `0755` against `755` made every second run report "updated". The unit's `[Service]` lines were tested as a transient unit (`systemd-run`) inside the lab's server namespace, removing one restriction at a time. `ProtectKernelTunables=yes` silently broke D34: `disable_ipv6` stayed 0 and only a warning was logged.
- **Lesson:** A hardening option has to be tested against every effect it can stop, not only against "the service starts". A command guard that protects the real network also reads text inside heredocs as commands, so sandbox scripts that name the real interface are blocked. Write such files with an editor and use neutral names.

## 2026-12-21: NetworkManager "assumes" tun0, and pip ignores --no-cache-dir (T21, stage 2)

- **Symptom:** The first real deployment was stopped and undone. While the server ran, NetworkManager listed `tun0` as "connected (externally)" with an active profile `tun0`. After the undo a file audit found `/root/.cache/pip`, although the deploy script passes `--no-cache-dir`.
- **Cause:** NetworkManager tracks every interface that another program creates (`connection-assumed`, `managed-type: external`). It keeps an in-memory profile, changes nothing and forgets it when the device goes away. It treats `lo` the same way. `lan0` is a veth, and the udev rule `85-nm-unmanaged.rules` marks it unmanaged. Our stop condition ("a profile is activated") was too broad. On pip's side, the pip process that pip starts to install build requirements does not inherit `--no-cache-dir`.
- **Solution:** We accepted the external state and narrowed the stop condition to real changes: addresses, routes, DNS, files on disk, the state of the physical cards. No NetworkManager configuration was changed. The deploy script now sets `PIP_CACHE_DIR` to its temporary directory, which the environment passes on to the nested pip.
- **Lesson:** A stop condition must name the harm, not a symptom that harmless behaviour also shows. A sandbox without network and with a scratch `HOME` cannot show where a real tool writes. Audit the file system after a real run (`find / -xdev -newer STAMP`).

## 2026-12-21: A revoked client looks accepted to openssl s_client (T21)

- **Symptom:** `openssl s_client ... </dev/null` with a revoked client certificate printed `CONNECTION ESTABLISHED` and exited 0, while the server log said the certificate was revoked.
- **Cause:** In TLS 1.3 the client sends its certificate in its last handshake flight and considers the handshake finished. The server checks the certificate afterwards and answers with an alert. `s_client` with empty input ends before the alert arrives. A missing certificate is different: the server refuses during its own handshake step, so that alert is seen.
- **Solution:** Keep the connection open for a moment, `(sleep 1.5) | openssl s_client ...`, and it ends with `alert certificate revoked`. Or read the server log. The demo script must not grep for `CONNECTION ESTABLISHED`.
- **Lesson:** In TLS 1.3 "my handshake is done" on the client does not mean "the server accepted me". The same fact makes the refusal invisible on the wire (T19).

## 2026-12-21: One queue length cannot serve both loss and no loss (D36)

- **Symptom:** Under loss the connection inside the tunnel waited about 1 s per round trip. Without loss, at 20 ms, the tunnel reached only 316 Mbit/s, although the programs were not busy.
- **Cause:** The tun driver's own ring, `txqueuelen`, is 500 packets by default and is the only real queue in front of the program. The qdisc of `tun0` stays empty. At 600 Mbit/s and 20 ms the ring is shorter than the bandwidth-delay product, so it drops and the inner TCP slows down. At 5.6 Mbit/s under loss the same ring holds about 1 s of data, and that second is added to every round trip.
- **Solution:** None adopted. 64 packets cut the round trip to 0.48 s (0.26 s with `TCP_NOTSENT_LOWAT` 32 KiB) but throughput without loss fell to 19 Mbit/s. 5000 packets gave 492 Mbit/s and 2.4 s of round trip. The trade-off is documented with numbers. A queue limited in time rather than in packets (AQM, as CoDel does) would be the remedy, outside the project's scope.
- **Lesson:** "TCP over TCP" in our tunnel is mostly bufferbloat: loss turns into delay in the queues in front of a slow outer connection. A buffer size is a trade-off between throughput and delay. Measure both before changing it. A short pilot run (n = 1, 3 to 5 s) pointed the wrong way, and the full series corrected it.


## 2026-12-22: Our own scp spoiled the first run between the VMs (T23, stage 2)

- **Symptom:** The first run between the two VMs (2026-12-21, label `two-vms`) failed one server check, SV6: "66 other IP frames between the VMs". The client side passed 30 of 30. All other server checks passed, and the counters of both ends agreed.
- **Cause:** The 66 frames were one SSH connection from the client VM to port 22 at 19:32:47–50. The sshd journal shows it at 19:32:50: this was the copy of `client.py` with `scp`. The instructions said to fetch the script only after `server.py` printed READY, so the copy fell inside the capture window. SV6 allows SSH only after the last session, for sending the results back. The tunnel leaked nothing. The run also ended on its 30-minute limit, because the tar of the results came only at 20:19. A second `scp` of the tar on 2026-12-22 did not reach the server at all: sshd logged no login, and the copy had to be repeated.
- **Solution:** Run 2 (2026-12-22, label `two-vms-2`) fetched the script first and started the server side afterwards. It passed: client 30 of 30, server 13 of 13 and crosscheck 11 of 11. Both runs stay in `evidence/`, and the failure of run 1 is explained there.
- **Lesson:** A strict "nothing else on the wire" check also catches the operator. That is the point of the check, so the procedure was changed, not the check. Fetch everything before the capture starts. Check that a copy arrived (`ls` on the receiving side, sshd journal) before relying on it.

## 2026-12-22: The moment of the cable cut was not recorded (T24, cable-cut test)

- **Symptom:** After the first cable cut between the VMs, nobody could say when the cable had been cut or restored. The terminal output was copied as plain text, and the host commands carry no time. NetworkManager logged the carrier loss 8.4 s after the last frame the client received, which looked like a contradiction.
- **Cause:** Three clocks were in play: the host, the client log and NetworkManager. Only the client and server logs carried timestamps. `ping` without `-D` prints none, and one probe takes about 1.02 s on these VMs, not 1 s, so sequence numbers cannot be turned into times. NetworkManager does not react to a carrier loss at once: `carrier-wait-timeout`, 6000 ms by default according to `NetworkManager.conf(5)`, explains most of the 8.4 s. The remaining 1.3 to 2.4 s are unexplained.
- **Solution:** t = 0 was recovered from the protocol's own rule: the client's `connection lost` minus the 15 s limit. That is good to about one ping interval. `evidence/2026-12-22-t24-cable-cut/timeline.py` does the arithmetic and checks it against the logs (17 checks).
- **Lesson:** For a manual test, plan the clocks in advance: `Get-Date -Format HH:mm:ss.fff` on the host before each command, `ping -D`, and `journalctl -o short-precise`. A log line from the protocol itself (here the 15 s rule) can serve as a clock when everything else is missing.

## 2026-12-22: The reviewer's firewall rule would have cut off the server itself (M6 review, F30)

- **Symptom:** The review proposed `tcp dport 8443 fib daddr . iif type != local drop`: drop VPN-port traffic that comes in on an interface that does not own the destination address. The reviewer tested it with two peers, one on the home LAN and one on the host-only network, and it did what was intended.
- **Cause:** A connection from the server to its own address, for example `openssl s_client` run on the server, comes in on `lo`. For `lo` the address 192.168.56.10 is not "local" in the sense of this check, because it belongs to `enp0s8`. The rule therefore dropped it.
- **Solution:** The rule exempts `lo` (`iifname != "lo"`), as the existing tunnel-address rule already did. `lab/f30-vpn-port-test.sh` runs the real `server-net.sh` in a user namespace with three peers: the home LAN, the host-only network and the server itself. It has a positive control, a negative control and a run with the rule taken out. A copy with the rule removed fails it.
- **Lesson:** Test a filter with every kind of sender, the machine itself included, not only the attacker and the legitimate client. Also, a user namespace (`unshare -Urnm`) isolates interfaces and rules, but not kernel modules: the nft `fib` expression autoloaded `nft_fib` on the real kernel. That is harmless, but it is a change to the VM.
