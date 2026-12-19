"""Packet rules: may this IPv4 packet enter the tunnel, or leave it? Pure logic, no I/O.

The kernel accepts almost anything on write() to a TUN device (a two-byte "packet", or one far
above the MTU), and the peer of the tunnel is a program that can send any bytes after its
certificate was accepted. So this module reads the header itself and decides for every packet.
It only passes or drops; it never repairs a packet.
"""

import struct
from dataclasses import dataclass
from enum import StrEnum
from ipaddress import IPv4Network

from busvpn.framing import MAX_MTU, MIN_MTU


class Drop(StrEnum):
    """Why a packet was dropped. The values are the words the status output prints."""

    NOT_IPV4 = "not IPv4"  # D29: IPv6 and everything else
    MALFORMED = "malformed"
    IP_OPTIONS = "IP options"
    TOO_LARGE = "too large"
    BAD_SOURCE = "bad source"
    BAD_DESTINATION = "bad destination"
    # Never returned by PacketRule.check. The session adds it when the kernel refuses a packet
    # that the rules had allowed (write() to the TUN device failed).
    KERNEL_REFUSED = "refused by the kernel"


# The fixed part of an IPv4 header, 20 bytes. Only the fields we need are read; "x" skips one.
#   offset 0, 1 byte: version (high 4 bits) and header length in 32-bit words (low 4 bits)
#   offset 1, 1 byte: type of service (skipped)
#   offset 2, 2 bytes: total length of header and data
#   offset 4, 8 bytes: identification, flags, fragment offset, TTL, protocol, checksum (skipped)
#   offset 12, 4 bytes: source address
#   offset 16, 4 bytes: destination address
_HEADER = struct.Struct("!BxH8xII")
_MIN_HEADER = _HEADER.size


@dataclass(frozen=True)
class PacketRule:
    """Who may send to whom through one direction of the tunnel.

    A packet is allowed when its source is inside one of `sources`, its destination inside one
    of `destinations`, and it is not longer than `mtu`. A single host is a /32 network.
    """

    sources: tuple[IPv4Network, ...]
    destinations: tuple[IPv4Network, ...]
    mtu: int

    def __post_init__(self) -> None:
        # Every allowed packet has to fit into a DATA frame, otherwise wrap() would fail.
        if not MIN_MTU <= self.mtu <= MAX_MTU:
            raise ValueError(f"MTU {self.mtu} is not between {MIN_MTU} and {MAX_MTU}")

    def check(self, packet: bytes) -> Drop | None:
        """Return why the packet must be dropped, or None if it is allowed.

        The first failing check names the reason, in this order: IP version, structure, options,
        size, source, destination. The order is part of what the counters mean: a packet that is
        both malformed and spoofed is counted as malformed, because its addresses cannot be
        trusted to be addresses.
        """
        if not packet:
            return Drop.MALFORMED
        if packet[0] >> 4 != 4:
            return Drop.NOT_IPV4  # also for a packet too short to be IPv6
        if len(packet) < _MIN_HEADER:
            return Drop.MALFORMED
        version_and_length, total_length, source, destination = _HEADER.unpack_from(packet)
        header_length = (version_and_length & 0x0F) * 4
        if header_length < _MIN_HEADER or header_length > total_length:
            return Drop.MALFORMED
        # The total length must equal what we really got. Shorter means the packet is cut off.
        # Longer means trailing bytes: the kernel would silently ignore them, but we do not
        # pass on bytes that nobody can account for, because every later reader (a firewall, a
        # capture, the receiving stack) could cut the packet at a different place.
        if total_length != len(packet):
            return Drop.MALFORMED
        # Our endpoints need no IP options. The dangerous ones are source routes, which make
        # the real destination something other than the destination field checked below.
        if header_length > _MIN_HEADER:
            return Drop.IP_OPTIONS
        if total_length > self.mtu:
            return Drop.TOO_LARGE
        # The header checksum is not verified here. The IP stack of the kernel that receives the
        # packet does that (the server or client kernel after write() to the TUN device), and a
        # packet with a wrong checksum harms nobody but its sender.
        # Fragments need no special case: each one carries both addresses.
        if not _contains(self.sources, source):
            return Drop.BAD_SOURCE
        if not _contains(self.destinations, destination):
            return Drop.BAD_DESTINATION
        return None


def _contains(networks: tuple[IPv4Network, ...], address: int) -> bool:
    # Compares integers instead of building an IPv4Address for every packet.
    return any(address & int(net.netmask) == int(net.network_address) for net in networks)
