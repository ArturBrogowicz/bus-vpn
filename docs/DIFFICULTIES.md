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
