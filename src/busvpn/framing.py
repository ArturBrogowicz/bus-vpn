"""Frames: the messages that cross the TLS connection. Pure logic, no I/O.

TCP and TLS carry a stream of bytes and do not keep message boundaries, so every message starts
with its own header:

    | type: 1 byte | length of the payload: 2 bytes, big endian | payload |

Everything that arrives here comes from the network and is untrusted, also after the TLS
handshake. The decoder therefore checks the type and the length before it waits for a payload,
and it never holds more than one incomplete frame.
"""

import struct
from dataclasses import dataclass
from enum import IntEnum
from ipaddress import IPv4Address, IPv4Interface
from typing import Self

PROTOCOL_VERSION = 1

MIN_DATA = 20  # the smallest IPv4 header; anything shorter cannot be an IP packet
MAX_DATA = 1500  # the largest MTU we accept, so any allowed packet fits into one frame
MIN_MTU = 576  # RFC 791: every IPv4 host must accept a datagram of this size
MAX_MTU = MAX_DATA

# The client builds its tunnel device from WELCOME, so these limits protect the client.
# The prefix is limited because the kernel adds an on-link route for the whole subnet: a
# prefix of /1 would send half of all addresses into the tunnel. /31 and /32 are excluded
# because they have no network and broadcast address to tell apart from hosts.
MIN_PREFIX = 16
MAX_PREFIX = 30

_HEADER = struct.Struct("!BH")
_HEADER_SIZE = _HEADER.size
_WELCOME = struct.Struct("!B4sB4sH")


class FrameType(IntEnum):
    DATA = 1
    WELCOME = 2
    KEEPALIVE = 3
    CLOSE = 4


class CloseReason(IntEnum):
    SHUTDOWN = 1
    BUSY = 2
    REPLACED = 3
    PROTOCOL_ERROR = 4


Frame = tuple[FrameType, bytes]

# Allowed payload length per type: smallest and largest.
_PAYLOAD_LENGTH: dict[FrameType, tuple[int, int]] = {
    FrameType.DATA: (MIN_DATA, MAX_DATA),
    FrameType.WELCOME: (_WELCOME.size, _WELCOME.size),
    FrameType.KEEPALIVE: (0, 0),
    FrameType.CLOSE: (1, 1),
}


class FramingError(Exception):
    """The peer sent something that is not a valid frame. The session must be closed.

    The stream cannot be resynchronised, because there is no marker to search for.
    """


# --- the rules, shared by encoder and decoder so that they cannot drift apart ---


def _length_problem(kind: FrameType, length: int) -> str | None:
    low, high = _PAYLOAD_LENGTH[kind]
    if low <= length <= high:
        return None
    expected = f"exactly {low}" if low == high else f"{low} to {high}"
    return f"{kind.name} frame with {length} payload bytes, expected {expected}"


def _content_problem(kind: FrameType, payload: bytes) -> str | None:
    # An unknown reason would make every reader of CLOSE handle a value that cannot exist.
    if kind is FrameType.CLOSE and payload[0] not in CloseReason:
        return f"CLOSE frame with unknown reason {payload[0]}"
    return None


# --- encoder ---


def encode(kind: FrameType, payload: bytes = b"") -> bytes:
    """Build one frame. Raises ValueError for a frame the decoder would refuse.

    That is a bug in our own code, not bad input from the peer. FramingError is reserved for
    the peer, so a bug is never mistaken for an attack and the other way round.
    """
    kind = FrameType(kind)
    problem = _length_problem(kind, len(payload)) or _content_problem(kind, payload)
    if problem is not None:
        raise ValueError(f"cannot encode: {problem}")
    return _HEADER.pack(kind, len(payload)) + payload


# --- decoder ---


class FrameDecoder:
    """Turns the bytes of a stream into frames, whatever way the stream was cut."""

    def __init__(self) -> None:
        self._buffer = b""
        self._error: FramingError | None = None

    @property
    def buffered(self) -> int:
        """Bytes held back for an incomplete frame. Never more than one frame less a byte."""
        return len(self._buffer)

    def feed(self, data: bytes) -> list[Frame]:
        """Add received bytes, return every frame that is now complete (possibly none).

        Raises FramingError at the first invalid type or length. Frames that were complete
        earlier in the same call are then discarded: a peer that breaks the protocol gets no
        more processing. After an error every further call raises as well, so a caller that
        forgets to close the session cannot read on from the middle of a broken stream.
        """
        if self._error is not None:
            raise FramingError(f"the stream is broken: {self._error}")
        try:
            frames, self._buffer = _split(self._buffer + data)
        except FramingError as exc:
            self._error = exc
            self._buffer = b""  # nothing the peer sent stays in memory
            raise
        return frames


def _split(data: bytes) -> tuple[list[Frame], bytes]:
    """Cut the complete frames off the front of data; return them and the rest."""
    frames: list[Frame] = []
    pos = 0
    while pos < len(data):
        # One byte is enough to refuse a type, three are enough to refuse a length. Waiting
        # for the payload first would let a bad header hold buffer space.
        kind = _frame_type(data[pos])
        if len(data) - pos < _HEADER_SIZE:
            break
        length = int.from_bytes(data[pos + 1 : pos + _HEADER_SIZE], "big")
        problem = _length_problem(kind, length)
        if problem is not None:
            raise FramingError(problem)
        end = pos + _HEADER_SIZE + length
        if len(data) < end:
            break
        payload = data[pos + _HEADER_SIZE : end]
        problem = _content_problem(kind, payload)
        if problem is not None:
            raise FramingError(problem)
        frames.append((kind, payload))
        pos = end
    return frames, data[pos:]


def _frame_type(value: int) -> FrameType:
    try:
        return FrameType(value)
    except ValueError:
        raise FramingError(f"unknown frame type {value}") from None


# --- WELCOME: the one structured payload ---


def _is_host_address(ip: IPv4Address) -> bool:
    # Reserved is 240.0.0.0/4, which includes the limited broadcast address 255.255.255.255.
    special = ip.is_unspecified or ip.is_loopback or ip.is_multicast
    return not (special or ip.is_link_local or ip.is_reserved)


@dataclass(frozen=True)
class Welcome:
    """What the server tells the client after login: its address, the server's, the MTU.

    The client configures its TUN device from these values, so the checks sit in the
    constructor. A Welcome that exists is usable; the server cannot build a bad one by mistake
    (ValueError), and the client cannot receive one (FramingError from unpack).
    """

    address: IPv4Interface  # the client's own address with the prefix length of the tunnel
    server: IPv4Address  # the server's address inside the tunnel
    mtu: int

    def __post_init__(self) -> None:
        network = self.address.network
        if not MIN_PREFIX <= network.prefixlen <= MAX_PREFIX:
            raise ValueError(
                f"prefix length {network.prefixlen} is not between {MIN_PREFIX} and {MAX_PREFIX}"
            )
        if not MIN_MTU <= self.mtu <= MAX_MTU:
            raise ValueError(f"MTU {self.mtu} is not between {MIN_MTU} and {MAX_MTU}")
        if self.server == self.address.ip:
            raise ValueError(f"client and server have the same address {self.server}")
        if self.server not in network:
            raise ValueError(f"server {self.server} is not in the subnet {network}")
        for role, ip in (("client", self.address.ip), ("server", self.server)):
            if ip in (network.network_address, network.broadcast_address):
                raise ValueError(f"{role} address {ip} is the network or broadcast address")
            if not _is_host_address(ip):
                raise ValueError(f"{role} address {ip} cannot belong to a host")

    def pack(self) -> bytes:
        return _WELCOME.pack(
            PROTOCOL_VERSION,
            self.address.ip.packed,
            self.address.network.prefixlen,
            self.server.packed,
            self.mtu,
        )

    @classmethod
    def unpack(cls, payload: bytes) -> Self:
        """Read a WELCOME payload. Raises FramingError unless every value is acceptable."""
        problem = _length_problem(FrameType.WELCOME, len(payload))
        if problem is not None:
            raise FramingError(problem)
        version, client, prefix, server, mtu = _WELCOME.unpack(payload)
        if version != PROTOCOL_VERSION:
            raise FramingError(
                f"WELCOME has protocol version {version}, this program speaks {PROTOCOL_VERSION}"
            )
        try:
            return cls(IPv4Interface((client, prefix)), IPv4Address(server), mtu)
        except ValueError as exc:
            raise FramingError(f"invalid WELCOME: {exc}") from exc
