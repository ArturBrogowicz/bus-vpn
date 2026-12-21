"""D03, D05: one client at a time. Another name is told "busy" and the first session goes on (at its
first attempt that ends it with exit code 4, and D35 keeps that; the case after a cut is in
test_reconnect.py); the same name replaces its old session (after a network cut the old one may be
dead and the server has not noticed yet).

The second connection comes from the WAN router, because tun0 and the routes belong to a node, and
a second client in the first one's node would clash with them instead of testing the server.
"""

import signal

from .harness import SESSION_ENDED, TUNNEL_SERVER, Lab
from .tools import assert_the_tunnel_is_gone


def test_another_name_is_told_busy_and_the_first_session_goes_on(lab: Lab) -> None:
    """D03, D05. client2 while client1 is connected: exit code 4 and the sentence "busy", the
    reason in the log of the server, no tun0 for client2, and client1 keeps working. When client1
    has left, client2 gets in: the refusal was about the active session, not about client2."""
    server = lab.server()
    first = lab.client()
    assert lab.ping("client", TUNNEL_SERVER, count=3).received == 3
    watch = lab.watch_links("wan")

    second = lab.client(lab.pki.client("client2"), node="wan", lan=[], wait=False)
    assert second.wait_exit(timeout=15) == 4, second.failure_text("exit code is not 4")
    assert second.log.strip() == "busvpn: error: the server is busy, another client is connected"
    server.wait_for(
        r"WARNING connection from \S+ closed: 'client2' is refused, the session of 'client1' is "
        r"active \(busy\)",
        timeout=5,
    )
    assert "tun0" not in watch.events
    assert "session started: 'client2'" not in server.log

    assert first.alive
    assert lab.ping("client", TUNNEL_SERVER, count=3).received == 3
    assert "replaced" not in server.log

    assert first.stop(signal.SIGINT) == 0
    server.wait_for(SESSION_ENDED, timeout=5)
    third = lab.client(lab.pki.client("client2"), node="wan", lan=[])
    assert lab.ping("wan", TUNNEL_SERVER, count=3).received == 3
    assert "session started: 'client2'" in server.log
    assert third.stop(signal.SIGINT) == 0


def test_the_same_name_replaces_the_old_session(lab: Lab) -> None:
    """D05. client1 connects again, from another place, while its first session is open: the server
    tells the old client "replaced" (exit code 4, its own sentence), the new session works, and the
    old one's tun0 is gone."""
    server = lab.server()
    old = lab.client()
    assert lab.ping("client", TUNNEL_SERVER, count=3).received == 3

    new = lab.client(node="wan", lan=[])
    server.wait_for(
        r"session of 'client1' ended: replaced by a new connection of 'client1' from "
        r"203\.0\.113\.1:\d+",
        timeout=5,
    )
    assert old.wait_exit(timeout=15) == 4, old.failure_text("exit code is not 4")
    assert old.log.strip().endswith(
        "busvpn: error: the server replaced this connection by a newer one"
    )
    assert_the_tunnel_is_gone(old, "ERROR")  # a final end after a session (D35): the line before it
    assert lab.ping("wan", TUNNEL_SERVER, count=3).received == 3
    assert "tun0" not in lab.run("client", "ip", "-br", "link").stdout
    assert server.alive
    assert new.stop(signal.SIGINT) == 0
