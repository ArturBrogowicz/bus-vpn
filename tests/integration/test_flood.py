"""R7, D05, T15, finding F6: a real client on a slow line logs in during a flood of silent
connections from one other address.

The server has 8 places for connections that have not logged in (MAX_PENDING). A flood of 140 per
second from one address fills them in 57 ms. When a place is needed the server closes a connection
(Server._evict_one). The rule "close the oldest of all" (before T15) closed the real client, because
over a line with a round trip of 80 ms its handshake takes longer than the flood needs to use up
all places, so the client is the oldest when its turn comes: 0 of 20 logins. The rule "close the
oldest connection of the address that holds the most" closes the attacker's own: 20 of 20.

Unit tests have this with addresses 127.0.0.x. Here it is the real thing: the real client over a
line of 80 ms, the real server with the firewall up, the flood from another node.
"""

import re
import signal
import time
from collections.abc import Callable
from dataclasses import dataclass

from .harness import CLIENT_READY, CLIENT_WAN, SERVER_WAN, Lab
from .tools import logged_at, peer_result, ping_rtt

Property = Callable[[str, object], None]  # the fixture record_property

FLOOD_RATE = 140  # connections per second
LOGINS = 3  # during the flood; all of them must work
DELAY_MS = 40  # each way: a round trip of about 80 ms
# The flood from node `wan` has this source address. It is not the client's.
ATTACKER = "203.0.113.1"

# How long a login may take, and why. The time is that from the start of the program to its
# "connected to" line, so it contains the start of Python and the set-up of the device and the
# routes, which a flood does not touch. That part is measured in the same test, on a login before
# the flood (the baseline, 0.4 s here). What the flood can change is the login itself: three round
# trips (TCP, handshake, WELCOME) of 80 ms, 0.24 s, during which the server also has the flood to
# serve. Ten times that is allowed on top of the baseline: 2.4 s. A login that rides on one of the
# limits of the programs (10 s each for connect, handshake and WELCOME) is far outside it.
SLACK_S = 10 * 3 * 2 * DELAY_MS / 1000


@dataclass(frozen=True)
class Login:
    ok: bool  # "connected to" was logged
    seconds: float  # from the start of the program to that line, or to the end of the wait
    exit_code: int | None  # of a client that ended before it was connected
    log: str


def log_in_and_out(lab: Lab, limit: float) -> Login:
    """Start the client, wait up to `limit` seconds for it to be connected or to end, stop it."""
    started = time.time()
    client = lab.client(wait=False)
    deadline = time.monotonic() + limit
    while time.monotonic() < deadline:
        if re.search(CLIENT_READY, client.log) or not client.alive:
            break
        time.sleep(0.02)
    connected = re.search(CLIENT_READY, client.log) is not None
    seconds = logged_at(client, CLIENT_READY) - started if connected else time.time() - started
    exit_code = None if client.alive else client.returncode
    log = client.log
    if client.alive:
        client.stop(signal.SIGINT)
    return Login(connected, seconds, exit_code, log)


def test_a_real_client_on_a_slow_line_logs_in_every_time_during_a_flood_from_one_address(
    lab: Lab, record_property: Property
) -> None:
    """R7, D05, T15, F6. 140 silent connections per second from 203.0.113.1, a client with a round
    trip of 80 ms that logs in three times. All three work. Controls: the round trip is really about
    80 ms, the flood is really about 140 per second and the server really closes nearly all of
    its connections to make room, and the same login without the flood works and takes about as
    long."""
    server = lab.server()
    lab.gateway()  # the firewall of deploy/server-net.sh is up, as on the real server
    lab.delay(DELAY_MS)
    ping = lab.ping("client", SERVER_WAN, count=7, interval=0.2)
    assert ping.received == 7, ping.output
    # The delay is 2 x 40 ms, and the rest of the lab adds a fraction of a millisecond. A noisy
    # machine can only make a reply later, so the smallest says what the line is and the median
    # that most replies are not held up.
    rtt_min, rtt_median, rtt_max = ping_rtt(ping)
    assert 79 <= rtt_min <= 85 and rtt_median <= 95, f"the round trip is not 80 ms:\n{ping.output}"

    baseline = log_in_and_out(lab, limit=10)
    assert baseline.ok, f"a login without any flood failed:\n{baseline.log}"
    limit = baseline.seconds + SLACK_S

    flood = lab.flood(FLOOD_RATE, seconds=60)
    # The places are full when the server has begun to close connections to make room.
    server.wait_for(r"8 handshakes are pending", timeout=10)
    logins = [log_in_and_out(lab, limit) for _ in range(LOGINS)]
    flood.stop(signal.SIGINT)
    counted = peer_result(flood)

    seconds = [round(login.seconds, 2) for login in logins]
    print(  # for the evidence (-rP); the same values go to record_property
        f"round trip min/median/max {rtt_min}/{rtt_median}/{rtt_max} ms; "
        f"baseline login {baseline.seconds:.2f} s, limit {limit:.2f} s; logins {seconds} s; "
        f"flood {counted}"
    )
    record_property("rtt_ms", [rtt_min, rtt_median, rtt_max])
    record_property("login_seconds", seconds)
    record_property("baseline_seconds", round(baseline.seconds, 2))
    record_property("flood", counted)

    # The controls come first: a login that works in a flood that did nothing proves nothing.
    assert counted["rate"] >= 100, f"the flood was too weak: {counted}"
    assert counted["closed_young"] >= 0.8 * counted["opened"], (
        f"the server did not close the connections to make room, so the places were not full: "
        f"{counted}"
    )
    # Every line about a connection that was closed to make room is about the attacker. The
    # server writes ten such lines per window of five seconds, so these are the first ones.
    victims = re.findall(r"connection from (\S+?):\d+ closed: 8 handshakes are pending", server.log)
    assert victims, (
        "no line about a connection closed to make room: the flood did not fill the places"
    )
    assert CLIENT_WAN not in victims, "the server closed the connection of the real client"
    assert set(victims) == {ATTACKER}, victims

    failed = [login for login in logins if not login.ok]
    assert not failed, (
        f"{len(failed)} of {LOGINS} logins failed during the flood (exit code "
        f"{[login.exit_code for login in failed]}); the first:\n{failed[0].log}"
    )
    slow = [round(login.seconds, 2) for login in logins if login.seconds > limit]
    assert not slow, (
        f"logins took {slow} s, the limit is {limit:.1f} s ({baseline.seconds:.1f} + {SLACK_S})"
    )
