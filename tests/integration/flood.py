"""A flood of silent connections from one address, for test_flood.py. It is not a test itself.

    flood.py <json>     keys: server, port, rate (connections per second), seconds

It opens TCP connections at that rate and says nothing, not even a TLS ClientHello: the cheapest
way to hold the places that the server has for connections that have not logged in. It plays an
attacker, so it checks nothing about the server. It keeps each connection until the server closes
it, and notes how old the connection was then. It ends after `seconds` or on SIGINT and prints one
line, `result: {json}`; the ages show whether the server closed the connections to make room
(young) or because their time was up (as old as its handshake limit).
"""

import json
import selectors
import signal
import socket
import sys
import time
from typing import Any

HOLD_AT_MOST = 400  # connections kept open at once: far below the limit of open files (1024)


def flood(settings: dict[str, Any]) -> dict[str, Any]:
    stop = False

    def on_signal(number: int, frame: object) -> None:
        nonlocal stop
        stop = True

    for number in (signal.SIGINT, signal.SIGTERM):
        signal.signal(number, on_signal)

    selector = selectors.DefaultSelector()
    opened_at: dict[socket.socket, float] = {}
    ages: list[float] = []  # of the connections that the server closed
    opened = failed = behind = 0
    interval = 1 / settings["rate"]
    started = time.monotonic()
    next_at = started
    while not stop and time.monotonic() - started < settings["seconds"]:
        now = time.monotonic()
        if now - next_at > 0.5:  # this process was held up: no burst to make up for it
            next_at, behind = now, behind + 1
        while next_at <= now and len(opened_at) < HOLD_AT_MOST:
            try:
                sock = socket.create_connection((settings["server"], settings["port"]), timeout=2)
            except OSError:
                failed += 1
            else:
                sock.setblocking(False)
                selector.register(sock, selectors.EVENT_READ)
                opened_at[sock] = time.monotonic()
                opened += 1
            next_at += interval
        for key, _ in selector.select(max(0.0, min(next_at - time.monotonic(), 0.01))):
            sock = key.fileobj
            assert isinstance(sock, socket.socket)
            try:
                data = sock.recv(4096)
            except BlockingIOError:
                continue
            except OSError:  # a reset also means that the server has closed it
                data = b""
            if not data:  # the server sent nothing before: this is its close
                ages.append(time.monotonic() - opened_at.pop(sock))
                selector.unregister(sock)
                sock.close()
    seconds = time.monotonic() - started
    return {
        "opened": opened,
        "failed": failed,
        "held_up": behind,
        "seconds": round(seconds, 3),
        "rate": round(opened / seconds, 1),
        "closed_by_server": len(ages),
        "closed_young": sum(age < 5 for age in ages),  # the server's limit is 10 s
        "oldest_closed": round(max(ages, default=0.0), 3),
        "still_open": len(opened_at),
    }


if __name__ == "__main__":
    print(f"result: {json.dumps(flood(json.loads(sys.argv[1])))}", flush=True)
    sys.exit(0)
