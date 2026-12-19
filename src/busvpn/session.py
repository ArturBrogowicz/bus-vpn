"""State of one session: who the peer is, which packets may pass, and what was counted.

Pure logic, no I/O. The event loop reads a packet from the TUN device and calls wrap(); it gets
a frame to send or None. It receives a DATA payload and calls accept(); it gets a yes or no
before it writes to the TUN device, and calls refused_by_kernel() if that write fails. Every
decision about a packet is made here, in one place.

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

    def __init__(self, peer: str, outbound: PacketRule, inbound: PacketRule) -> None:
        self.peer = peer  # the name from the verified certificate
        self.counters = Counters()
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

    def summary(self, outbound: str, inbound: str) -> str:
        """The counters for the log line at the end of a session: what passed, and why not the
        rest. The two words name the directions for the reader, such as "to client"."""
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
        return "; ".join(parts)
