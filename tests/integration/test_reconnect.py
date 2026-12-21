"""G8, D05, D14, D32, F1: what the real client and the real server do when the line is interrupted.

The unit tests (tests/unit/test_client.py, sections 9 and 10) know every branch with a fake server.
What only the lab shows is the kernel's part: that dead peer detection really fires on both sides
when packets just stop, that tun0 and its routes stay and nothing private leaves in the clear
(proved by a capture that can be seen to work), and that the new session is a new TCP connection
which the server accepts. The cut is `tc netem loss 100%` in the router (Lab.cut).

What the client does after an interruption (client.py, Backoff): pause 1, 2, 4 ... s, then an
attempt that has CONNECT_TIMEOUT = 10 s for TCP and as much for the handshake. How long it takes
until the client is back after the line is repaired follows from that, and each wait below says
how it is derived.
"""

import json
import re
import signal
import time

from .harness import (
    CLIENT_WAN,
    CUT_CLIENT,
    CUT_WAN,
    LAN_HOST,
    PORT,
    SERVER_READY,
    SERVER_WAN,
    SESSION_ENDED,
    TUNNEL_SERVER,
    Lab,
    Program,
    wait_until,
)
from .test_crl import REFUSED
from .test_identity import nothing_opened
from .tools import assert_the_tunnel_is_gone, logged_at
from .wire import TLS_DATA, count_between, foreign_traffic, private_frames

# Seconds from the cut until a side ends the session. The peer sends a KEEPALIVE after 5 s of its
# own silence and a side that has heard nothing for 15 s gives up, so the end comes 10 to 15 s after
# the cut, depending on when the last frame arrived. 8 and 20 leave room for a slow machine and
# still fail for an end that is instant (a reset, which is not what a cut does) or one that never
# comes.
DEAD_PEER = (8.0, 20.0)

# Seconds from the repair until the client is back, if it waits for the pause of 2 s that follows
# its first failed attempt: the pause, plus a TCP connect, a handshake and WELCOME, which take
# about 0.1 s in the lab. The rest is slack for a loaded machine.
AFTER_PAUSE = 2.0 + 3.0

# Seconds from the repair until the client has had the answer of the server, when the repair came at
# any moment of an attempt. The kernel repeats a SYN 1, 3 and 7 s after the first, so the next one
# is at most 4 s away, or the attempt (10 s) has ended and the pause of 2 s follows: 3 + 2 s in the
# worst case. Plus the slack as above.
AFTER_REPAIR = 5.0 + 5.0


def assert_in_order(text: str, patterns: list[str]) -> None:
    """Every pattern is in the text, each after the one before."""
    at = 0
    for pattern in patterns:
        found = re.compile(pattern).search(text, at)
        assert found, f"{pattern!r} is not in the log after position {at}:\n{text}"
        at = found.end()


def last_line(text: str) -> str:
    return text.strip().splitlines()[-1]


def end_the_client(lab: Lab, client: Program) -> float:
    """Stop the client, wait until tun0 is gone, and send three pings to the LAN. Without the
    client the private networks follow the default route, in the clear (F1, accepted in
    docs/DECISIONS.md: no kill switch). That is the control for a capture of the WAN that must show
    nothing of the kind: the same capture and the same filter do see it when it happens. Returns the
    time at which the client was gone; what the capture holds after that is the control."""
    assert client.stop(signal.SIGINT) == 0
    wait_until(
        "tun0 to be removed",
        lambda: "tun0" not in lab.run("client", "ip", "-br", "link").stdout,
        timeout=5,
    )
    gone = time.time()
    assert lab.ping("client", LAN_HOST, count=3, wait=0.5).received == 0
    return gone


def test_a_wan_cut_ends_both_sessions_nothing_leaks_and_the_tunnel_returns_after_the_repair(
    lab: Lab,
) -> None:
    """G8, D32, D05, F1. Both directions of the WAN are cut until the client has failed one attempt,
    and then repaired.

    * Both sides end the session within DEAD_PEER, each for the reason "nothing has arrived".
    * The client keeps tun0, its address and its routes, and the kernel still sends the private
      networks into tun0: the pings of the cut are in the capture of tun0 and on the WAN is no
      packet that names a private address. The same capture sees the TLS traffic before the cut and
      the client's SYNs during it, so a zero is not blindness.
    * After the repair the client is back within AFTER_PAUSE, the server has freed the place by
      itself (a new session, no "replaced") and ping works. What the pings of the cut left in the
      queue of tun0 is thrown away, not sent.
    """
    server = lab.server()
    lab.gateway()
    from_client = lab.capture("wan", "c0")  # what the client sends reaches the router here
    from_server = lab.capture("wan", "s0")  # and what the server sends here
    client = lab.client()
    tun = lab.capture("client", "tun0")
    connected = lab.net_state("client")
    for target in (LAN_HOST, TUNNEL_SERVER):
        assert lab.ping("client", target).received == 3, f"no answer from {target} before the cut"

    t_cut = lab.cut(CUT_WAN)
    # The client does not know yet. Its pings go into a TCP connection that nobody answers.
    assert lab.ping("client", LAN_HOST, count=3, wait=0.5).received == 0
    server.wait_for(SESSION_ENDED, timeout=DEAD_PEER[1])
    client.wait_for(r"the connection ended: ", timeout=DEAD_PEER[1])
    for side, program, who, line in (
        ("server", server, "client", SESSION_ENDED),
        ("client", client, "server", r"the connection ended: "),
    ):
        took = logged_at(program, line) - t_cut
        assert DEAD_PEER[0] <= took <= DEAD_PEER[1], (
            f"the {side} ended the session {took:.1f} s after the cut"
        )
        print(f"the {side} ended the session {took:.1f} s after the cut")
        silence = rf"connection lost: nothing has arrived from the {who} for 1[5-9] s"
        assert re.search(silence, program.log), program.failure_text(f"the {side} gave no reason")

    # Now the client has no session, and still sends nothing in the clear.
    for target in (LAN_HOST, TUNNEL_SERVER):
        assert lab.ping("client", target, count=3, wait=0.5).received == 0
    client.wait_for(
        r"attempt 1 failed: cannot reach the server 203\.0\.113\.2:8443: timed out", timeout=15
    )
    assert lab.net_state("client") == connected, "the client changed tun0 or its routes"
    routed = json.loads(lab.run("client", "ip", "-j", "route", "get", LAN_HOST).stdout)
    assert routed[0]["dev"] == "tun0", "private traffic would not go into tun0 during the cut"
    assert client.alive and server.alive

    t_fix = lab.repair(CUT_WAN)
    client.wait_for(
        r"connected again after \d+ s without a tunnel, TLSv1\.3", timeout=AFTER_PAUSE + 2
    )
    back = logged_at(client, r"connected again") - t_fix
    assert back <= AFTER_PAUSE, f"the client was back {back:.1f} s after the repair"
    print(f"the client was back {back:.1f} s after the repair")
    for target in (LAN_HOST, TUNNEL_SERVER):
        assert lab.ping("client", target).received == 3, f"no answer from {target} after the repair"

    assert_in_order(
        client.log,
        [
            r"connected to ",
            r"the connection ended: ",
            r"next attempt in 1 s",
            r"attempt 1 failed: ",
            r"next attempt in 2 s",
            r"packets were thrown away that waited for the tunnel",
            r"connected again after ",
        ],
    )
    discarded = re.search(r"(\d+) packets were thrown away", client.log)
    assert discarded and int(discarded[1]) >= 6, (
        "the pings of the cut in tun0's queue were not discarded"
    )
    assert_in_order(
        server.log,
        [r"session started: 'client1'", SESSION_ENDED, r"session started: 'client1'"],
    )
    assert "replaced" not in server.log, "the old session was still there, so it was not freed"

    tun_pcap = tun.stop()
    gone = end_the_client(lab, client)
    client_pcap, server_pcap = from_client.stop(), from_server.stop()
    # The positive control: the pings of the cut did enter tun0 (3 + 3 + 3 echo requests)...
    assert private_frames(tun_pcap, t_cut, t_fix) >= 9, "the pings of the cut are not in tun0"
    for name, pcap in (("client side", client_pcap), ("server side", server_pcap)):
        # ...and the WAN capture sees the encrypted traffic of the tunnel before the cut...
        before = count_between(pcap, TLS_DATA, None, t_cut)
        assert before > 0, f"{name} of the WAN: no TLS application data before the cut"
        # ...and something during it, so that it is not blind...
        assert count_between(pcap, f"tcp.port=={PORT}", t_cut, t_fix) > 0, (
            f"{name}: nothing in the cut"
        )
        # ...and still no packet that names a private address while the client ran, and nothing
        # else but the TLS connection.
        assert private_frames(pcap, None, gone) == 0, f"a private address in the clear, {name}"
        assert foreign_traffic(pcap, CLIENT_WAN, SERVER_WAN, PORT, until=gone) == []
    attempts = f"ip.src=={CLIENT_WAN} && tcp.flags.syn==1 && tcp.flags.ack==0"
    assert count_between(client_pcap, attempts, t_cut, t_fix) >= 1, "no attempt of the client seen"
    assert private_frames(client_pcap, gone, None) >= 3, "the control: no ping in the clear (F1)"


def test_a_server_killed_with_sigkill_and_started_again_gets_the_client_back(lab: Lab) -> None:
    """G8, D32, F1. kill -9 gives the server no chance to say goodbye. The client sees the
    connection break, its attempts are refused (nobody listens), and nothing private is sent in
    the clear meanwhile. A new server is accepted by the same client, which has never ended: its
    exit code stays unset, and ping works through the same tun0."""
    first = lab.server()
    lab.gateway()
    from_client = lab.capture("wan", "c0")
    client = lab.client()
    tun = lab.capture("client", "tun0")
    for target in (LAN_HOST, TUNNEL_SERVER):
        assert lab.ping("client", target).received == 3

    assert first.stop(signal.SIGKILL) == -9
    killed = time.time()
    client.wait_for(r"the connection ended: connection lost: ", timeout=5)
    client.wait_for(
        r"attempt 1 failed: cannot reach the server 203\.0\.113\.2:8443: Connection refused",
        timeout=10,
    )
    assert lab.ping("client", LAN_HOST, count=3, wait=0.5).received == 0  # nobody to answer

    # The row of pauses is 1, 2, 4 s ... so a server that listens again is found by the next
    # attempt, at most 4 s after it is up (and the restart itself takes about a second).
    second = lab.server()
    client.wait_for(r"connected again after ", timeout=4 + 4)
    back = logged_at(client, "connected again") - logged_at(second, SERVER_READY)
    print(f"the client was back {back:.1f} s after the server listened again")
    assert client.returncode is None and client.alive, "the client ended"
    for target in (LAN_HOST, TUNNEL_SERVER):
        assert lab.ping("client", target).received == 3, (
            f"no answer from {target} after the restart"
        )
    assert "session started: 'client1'" in second.log
    assert_in_order(
        client.log,
        [r"the connection ended: ", r"attempt 1 failed: ", r"connected again after "],
    )

    tun_pcap = tun.stop()
    gone = end_the_client(lab, client)
    client_pcap = from_client.stop()
    assert private_frames(tun_pcap, killed, None) >= 3, (
        "the ping of the interruption is not in tun0"
    )
    assert count_between(client_pcap, TLS_DATA, None, killed) > 0
    assert private_frames(client_pcap, None, gone) == 0, "a private address in the clear on the WAN"
    assert foreign_traffic(client_pcap, CLIENT_WAN, SERVER_WAN, PORT, until=gone) == []
    assert private_frames(client_pcap, gone, None) >= 3, "the control: no ping in the clear (F1)"


def test_a_certificate_revoked_during_the_cut_is_a_final_answer_when_the_line_is_back(
    lab_copy: Lab,
) -> None:
    """D12, D14, D32. client1 is cut off, the server frees the place, client1 is revoked, the line
    is repaired. The client's next attempt completes the handshake and the server refuses the
    certificate: that is the real server saying no, so the client ends with exit code 4 and the
    reason in its output, and does not retry for ever. The server logs the same reason, gives
    nobody a session, and the client leaves tun0 and its routes as it found them."""
    lab, pki = lab_copy, lab_copy.pki
    server = lab.server()
    lab.gateway()
    before = lab.net_state("client")
    client = lab.client()
    assert lab.ping("client", LAN_HOST).received == 3

    lab.cut(CUT_WAN)
    server.wait_for(SESSION_ENDED, timeout=DEAD_PEER[1])
    client.wait_for(r"the connection ended: ", timeout=DEAD_PEER[1])
    assert client.alive, "an interruption must not end the client"
    assert "revoked client1" in pki.run("revoke.sh", "client1")  # D14: read at the next login
    t_fix = lab.repair(CUT_WAN)

    assert client.wait_exit(timeout=AFTER_REPAIR) == 4, client.failure_text("exit code is not 4")
    print(f"the client ended {time.time() - t_fix:.1f} s after the repair")
    assert (
        last_line(client.log)
        == "busvpn: error: The peer refused our certificate: it has been revoked."
    )
    assert "connected again" not in client.log
    assert_the_tunnel_is_gone(client, "ERROR")  # a final end after a session (D35)
    server.wait_for(REFUSED + r"it has been revoked\.", timeout=5)
    assert server.log.count("session started") == 1, "the revoked certificate got a session"
    assert lab.wait_for_state("client", before) == before, "the client left something behind"
    assert server.alive


def test_a_place_taken_during_the_cut_is_waited_for_and_the_client_returns_when_it_is_free(
    lab: Lab,
) -> None:
    """D03, D05, D35, F1. client1 is cut off (its own link only, the server stays reachable from the
    router) and its session ends on the server. client2 logs in from another node and has the
    place. When the line is repaired, client1's next attempt is told BUSY by the real server.

    * client1 does not end. It keeps tun0, its address and its routes, says "next attempt in", and
      does not say that the tunnel is gone (it is not). Pings to the LAN during the wait go into
      tun0 and are not answered, and no packet that names a private address is on the WAN: the
      capture sees the attempts and the TLS traffic, and the same filter sees the pings in the
      clear when client1 is ended at the end (F1), so the zero is not blindness.
    * The session of client2 is not touched (no "replaced").
    * client2 is stopped right after the first BUSY. The server frees the place, and client1 is
      back within its pause plus slack, on the same tun0, and the pings work again.
    * Ended by SIGINT, client1 says once, as information, that the tunnel is gone.
    """
    server = lab.server()
    lab.gateway()
    before = lab.net_state("client")
    from_client = lab.capture("wan", "c0")  # what client1 sends reaches the router here
    client1 = lab.client()
    tun = lab.capture("client", "tun0")
    connected = lab.net_state("client")
    for target in (LAN_HOST, TUNNEL_SERVER):
        assert lab.ping("client", target).received == 3, f"no answer from {target} before the cut"

    t_cut = lab.cut(CUT_CLIENT)
    server.wait_for(SESSION_ENDED, timeout=DEAD_PEER[1])
    client1.wait_for(r"the connection ended: ", timeout=DEAD_PEER[1])
    client2 = lab.client(lab.pki.client("client2"), node="wan", lan=[])
    assert "session started: 'client2'" in server.log
    assert lab.ping("wan", TUNNEL_SERVER).received == 3
    t_fix = lab.repair(CUT_CLIENT)

    # The answer of the real server. Not final: client1 says when it will ask again.
    busy = r"attempt \d+ failed: the server is busy, another client is connected"
    pause = float(client1.wait_for(busy + r"\n.*next attempt in (\d+) s", timeout=AFTER_REPAIR)[1])
    t_busy = logged_at(client1, busy)
    print(f"client1 was told BUSY {t_busy - t_fix:.1f} s after the repair (next in {pause:g} s)")
    assert client1.alive, client1.failure_text("client1 ended at the BUSY (D32 before D35)")
    # It waits with tun0 in place: the tunnel is not gone, and the log must not say so.
    assert "The VPN has stopped" not in client1.log
    assert client2.alive, "the attempt of client1 ended the session of client2"

    # What client1 did before D35 at this point: it ended, tun0 was gone, and the pings left in the
    # clear. This is kept short (and nothing else is done here): the pause of client1 is running.
    t_ping = time.time()
    assert lab.ping("client", LAN_HOST, count=3, wait=0.3).received == 0
    t_pinged = time.time()

    # client2 leaves right now, and the server frees the place by itself.
    assert client2.stop(signal.SIGINT) == 0
    server.wait_for(r"session of 'client2' ended: the client ended it: SHUTDOWN", timeout=5)
    client1.wait_for(r"connected again after \d+ s without a tunnel, TLSv1\.3", timeout=pause + 5)
    back = logged_at(client1, r"connected again") - t_busy
    assert back <= pause + 5, (
        f"client1 was back {back:.1f} s after the BUSY, its pause was {pause} s"
    )
    print(f"client1 was back {back:.1f} s after the first BUSY (the pause was {pause:g} s)")
    assert client1.alive and client1.returncode is None
    # Same device (the index of the link is part of the state), same address, same routes.
    assert lab.net_state("client") == connected, "client1 did not return on the same tun0"
    for target in (LAN_HOST, TUNNEL_SERVER):
        assert lab.ping("client", target).received == 3, f"no answer from {target} after the return"
    assert_in_order(
        client1.log,
        [
            r"connected to ",
            r"the connection ended: ",
            r"next attempt in ",
            busy,
            r"next attempt in ",
            r"connected again after ",
        ],
    )
    assert "The VPN has stopped" not in client1.log, "said before the end, when it was not true"
    assert server.log.count("session started: 'client1'") == 2
    assert "replaced" not in server.log
    assert re.search(
        r"WARNING connection from \S+ closed: 'client1' is refused, the session of 'client2' is "
        r"active \(busy\)",
        server.log,
    )

    tun_pcap = tun.stop()
    gone = end_the_client(lab, client1)
    client_pcap = from_client.stop()
    assert_the_tunnel_is_gone(client1, "INFO")  # its own signal: once, and it is the last line
    assert lab.wait_for_state("client", before) == before, "client1 left something behind"
    # The positive controls. The pings of the wait entered tun0...
    assert private_frames(tun_pcap, t_ping, t_pinged) >= 3, "the pings of the wait are not in tun0"
    # ...the WAN capture sees the TLS traffic before the cut and the attempts of client1 after the
    # repair...
    assert count_between(client_pcap, TLS_DATA, None, t_cut) > 0, "no TLS data before the cut"
    attempts = f"ip.src=={CLIENT_WAN} && tcp.flags.syn==1 && tcp.flags.ack==0"
    assert count_between(client_pcap, attempts, t_fix, t_busy) >= 1, "no attempt seen"
    # ...and still no packet that names a private address while client1 ran, and nothing else but
    # the TLS connection.
    assert private_frames(client_pcap, None, gone) == 0, "a private address in the clear on the WAN"
    assert foreign_traffic(client_pcap, CLIENT_WAN, SERVER_WAN, PORT, until=gone) == []
    assert private_frames(client_pcap, gone, None) >= 3, "the control: no ping in the clear (F1)"
    assert server.alive
    print(f"from the first BUSY to the end of the test: {time.time() - t_busy:.1f} s")


def test_the_first_attempt_without_a_server_ends_with_code_3_and_changes_nothing(lab: Lab) -> None:
    """D32. At the first start every failure ends the program, and "nobody listens" is not the
    server saying no (exit code 3, not 4): the sentence is the refusal of the connection, and no
    device was opened. The control: the same configuration gets in as soon as the server runs."""
    before = lab.net_state("client")
    watch = lab.watch_links("client")

    client = lab.client(wait=False)
    assert client.wait_exit(timeout=15) == 3, client.failure_text("exit code is not 3")
    assert client.log.strip() == (
        f"busvpn: error: cannot reach the server {SERVER_WAN}:{PORT}: Connection refused"
    )
    nothing_opened(lab, before, watch.events)

    lab.server()
    again = lab.client()
    assert lab.ping("client", TUNNEL_SERVER).received == 3
    assert again.stop(signal.SIGINT) == 0
