"""State of one session: who the peer is, which packets may pass, what was counted, and whether
the peer still answers.

Pure logic, no I/O, no clock. The event loop reads a packet from the TUN device and calls wrap();
it gets a frame to send or None. It receives a DATA payload and calls accept(); it gets a yes or
no before it writes to the TUN device, and calls refused_by_kernel() if that write fails. Every
decision about a packet is made here, in one place. The decisions about time are made here too
(Heartbeat): the loop passes in the current time and does what the answer says.

Terms: "outbound" is the way from the TUN device to the peer, "inbound" the way from the peer to
the TUN device. Which addresses are allowed in each direction is decided by the caller, who
knows the roles (server or client) and the addresses; it passes them in as PacketRule objects.
"""

import logging
from collections import Counter
from dataclasses import dataclass, field

from busvpn.framing import FrameType, encode
from busvpn.packets import Drop, PacketRule

log = logging.getLogger(__name__)

# Seconds. TCP alone notices a dead network only after many minutes, as long as nobody sends. So
# both sides say "I am alive" when they have been quiet, and end the session when the other side
# has been quiet for three times as long, which tolerates two lost or late KEEPALIVE frames.
KEEPALIVE_INTERVAL = 5.0  # no frame sent for this long: send a KEEPALIVE
DEAD_AFTER = 15.0  # no frame received for this long: the peer is dead


class Heartbeat:
    """When did this side last send a frame, when did one last arrive, and what follows from it.

    Any frame counts in both directions, not only KEEPALIVE: a busy tunnel needs no extra frames,
    and a tunnel with traffic in one direction only still gets its KEEPALIVE the other way.
    Time is a number of seconds that the caller reads from time.monotonic(); it is passed in, so
    a test can say "20 s later" without waiting.
    """

    def __init__(self, now: float) -> None:
        # The login is the first frame in both directions (WELCOME), so both clocks start now.
        self._last_sent = now
        self._last_received = now

    def frame_sent(self, now: float) -> None:
        self._last_sent = now

    def frame_received(self, now: float) -> None:
        self._last_received = now

    def keepalive_due(self, now: float, queued: int) -> bool:
        """True: queue a KEEPALIVE now. `queued` is the number of bytes that the socket has not
        accepted yet. While there are any, no KEEPALIVE is added: the peer does not read or the
        network is full, and one more frame every 5 s would let the buffer grow without limit."""
        return queued == 0 and now - self._last_sent >= KEEPALIVE_INTERVAL

    def silence(self, now: float) -> float:
        """Seconds since the last frame arrived."""
        return now - self._last_received

    def peer_silent(self, now: float) -> bool:
        """True: nothing has arrived for DEAD_AFTER. This is not yet "dead". After a pause of
        this program the answer is True although frames are waiting in the socket, so the caller
        reads first and decides afterwards (link.receive_frames)."""
        return self.silence(now) >= DEAD_AFTER

    def seconds_to_next(self, now: float, queued: int) -> float:
        """How long the loop may sleep before keepalive_due() or peer_silent() can turn True.

        0 means "now". Never negative, so the result can go straight into select(). While output
        is queued the keepalive is not a reason to wake up: the loop wakes up when the socket
        takes data, and asks again.
        """
        left = self._last_received + DEAD_AFTER - now
        if queued == 0:
            left = min(left, self._last_sent + KEEPALIVE_INTERVAL - now)
        return max(0.0, left)


@dataclass
class Traffic:
    """What happened to the packets of one direction. Bytes are those of the IP packets."""

    packets: int = 0
    byte_count: int = 0
    dropped: Counter[Drop] = field(default_factory=Counter)


@dataclass
class Counters:
    outbound: Traffic = field(default_factory=Traffic)
    inbound: Traffic = field(default_factory=Traffic)


class Session:
    """One connected peer. State lives in the object, so a second client needs a second one."""

    def __init__(self, peer: str, outbound: PacketRule, inbound: PacketRule, now: float) -> None:
        self.peer = peer  # the name from the verified certificate
        self.counters = Counters()
        self.heartbeat = Heartbeat(now)  # `now` is the time of the login
        self._started = now  # for the duration in summary()
        self._outbound = outbound
        self._inbound = inbound

    def wrap(self, packet: bytes) -> bytes | None:
        """A packet read from the TUN device: return the DATA frame to send, or None to drop."""
        reason = self._outbound.check(packet)
        if reason is not None:
            self._drop("outbound", self.counters.outbound, reason, len(packet))
            return None
        self.counters.outbound.packets += 1
        self.counters.outbound.byte_count += len(packet)
        return encode(FrameType.DATA, packet)

    def accept(self, packet: bytes) -> bool:
        """The payload of a DATA frame from the peer: True if it may be written to the TUN."""
        reason = self._inbound.check(packet)
        if reason is not None:
            self._drop("inbound", self.counters.inbound, reason, len(packet))
            return False
        self.counters.inbound.packets += 1
        self.counters.inbound.byte_count += len(packet)
        return True

    def refused_by_kernel(self, size: int) -> None:
        """The TUN device refused a packet that accept() had allowed: it was not delivered.

        accept() has already counted the packet as passed. This takes that back, so that
        "packets" stays the number of packets that really reached the kernel, and counts the
        packet as dropped instead.
        """
        traffic = self.counters.inbound
        traffic.packets -= 1
        traffic.byte_count -= size
        self._drop("inbound", traffic, Drop.KERNEL_REFUSED, size)

    def _drop(self, direction: str, traffic: Traffic, reason: Drop, size: int) -> None:
        traffic.dropped[reason] += 1
        count = traffic.dropped[reason]
        # A peer (or a local program) that sends garbage must not be able to flood the log:
        # the first drop of each kind is a warning, the rest only shows with debug logging.
        # %r keeps a peer name with control characters from forging a log line.
        log.log(
            logging.WARNING if count == 1 else logging.DEBUG,
            "session %r: dropped %s packet of %d bytes: %s (%d of this kind so far)",
            self.peer,
            direction,
            size,
            reason,
            count,
        )

    def summary(self, outbound: str, inbound: str, now: float) -> str:
        """The log line for the end of a session: what passed, why not the rest, and how long it
        lasted. The two words name the directions for the reader, such as "to client"; `now` is
        the time of the end, as the clock of the login reads it."""
        parts = []
        for direction, traffic in (
            (outbound, self.counters.outbound),
            (inbound, self.counters.inbound),
        ):
            dropped = ", ".join(f"{reason}: {count}" for reason, count in traffic.dropped.items())
            parts.append(
                f"{direction}: {traffic.packets} packets, {traffic.byte_count} bytes, "
                f"dropped: {dropped or 'none'}"
            )
        # Last and after a "; ": whoever reads the counters (tests/integration/tools.py) takes the
        # text of the last direction up to the next ";".
        parts.append(f"lasted {_duration(now - self._started)}")
        return "; ".join(parts)


def _duration(seconds: float) -> str:
    """Whole seconds, the way a person reads them: 45 s, 12 min 34 s, 1 h 02 min 03 s."""
    minutes, secs = divmod(round(seconds), 60)
    hours, minutes = divmod(minutes, 60)
    if hours:
        return f"{hours} h {minutes:02d} min {secs:02d} s"
    if minutes:
        return f"{minutes} min {secs:02d} s"
    return f"{secs} s"
