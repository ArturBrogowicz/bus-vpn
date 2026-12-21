"""What a peer with a valid certificate can send after the login: streams for the property tests of
both programs (T17b), and the answer to "what must a program that follows the rules do with it".

A stream is the bytes that one TLS connection carries. Two kinds are made here:

* frame_streams(): whole frames. Some streams have only frames that the protocol allows after the
  login, some have one that it forbids (unknown type, a length that does not fit the type, a CLOSE
  with a reason that does not exist, a length field that lies), some have a valid CLOSE in the
  middle, with frames behind it, and some have a second WELCOME of the right length. That one is
  well formed, so it is not the decoder that refuses it but the rule of the link that after the
  login there is no WELCOME; it gets a scenario of its own so that every run reaches it, in front
  of any CLOSE. The DATA frames carry sound IPv4 packets, damaged ones, packets from the wrong
  source or to the wrong destination, and arbitrary bytes.
* raw_streams(): bytes that only may look like frames: noise, valid streams that end in the middle
  of a frame, and valid streams with a few bytes replaced.

reference() is the oracle. It follows the rules written down in docs/DECISIONS.md and in the module
docstrings (a frame of the wrong type or length ends the session, WELCOME after the login is a
violation, frames after CLOSE are not handled, DATA reaches the TUN device only if the packet
rule of that direction passes it). It does not look at the code of the programs: the frames are
cut by test_framing.reference_decode, which is written with plain numbers. The packet rule
is the one of busvpn.packets, because the question here is whether the programs apply it to every
packet and in order; whether the rule itself is right is the business of test_packets.py, and
assert_sound() checks every packet that reached the device once more with plain arithmetic.

One stream is sent in one TLS record (at most 16 KiB), so that the receiver sees it in one read:
a violation anywhere in it discards the frames that came before it in the same read
(FrameDecoder.feed), while a WELCOME after login is found only when the frames in front of it were
handled.

Every test that draws streams at random also has one fixed stream for each kind of end that its
guard demands (every_kind(), examples_of()). The guard says that a passing test has met each kind;
that was left to chance until a run of 69 examples did not draw a single SHUTDOWN, and it failed one
time in about fifteen without any fault in the program.
"""

from __future__ import annotations

import struct
from collections import Counter
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass, field
from ipaddress import IPv4Address, IPv4Network

from hypothesis import example
from hypothesis import strategies as st
from test_framing import reference_decode
from test_packets import explain_acceptance

from busvpn.framing import CloseReason, FrameType
from busvpn.packets import PacketRule

CLIENT_IP, SERVER_IP, LAN_IP = "10.10.10.2", "10.10.10.1", "10.10.20.2"
MTU = 1400

# What each side accepts from the other (the lab's addresses, D03/D29): the server takes packets
# from the client's address to itself or the LAN, the client takes the reverse.
_LAN = IPv4Network("10.10.20.0/24")
_HOST = {ip: IPv4Network(f"{ip}/32") for ip in (CLIENT_IP, SERVER_IP)}
TO_SERVER = PacketRule((_HOST[CLIENT_IP],), (_HOST[SERVER_IP], _LAN), MTU)
TO_CLIENT = PacketRule((_HOST[SERVER_IP], _LAN), (_HOST[CLIENT_IP],), MTU)

# Addresses that no direction allows as the source or the destination, or only one of them.
_OTHER_ADDRESSES = [
    "0.0.0.0",
    "10.10.10.3",
    "10.10.10.255",
    "10.10.20.0",
    "10.10.20.255",
    "127.0.0.1",
    "203.0.113.1",
    "8.8.8.8",
    "224.0.0.1",
    "255.255.255.255",
]
_PROTOCOL_TYPES = {int(kind) for kind in FrameType}
_REASONS = [int(reason) for reason in CloseReason]


def raw_frame(kind: int, payload: bytes, length: int | None = None) -> bytes:
    """A frame as the decoder reads it, whatever the content. `length` lies about the payload."""
    return struct.pack("!BH", kind, len(payload) if length is None else length) + payload


def data_frame(packet: bytes) -> bytes:
    return raw_frame(FrameType.DATA, packet)


# ---- packets -------------------------------------------------------------------------------


def _address(good: Sequence[str]) -> st.SearchStrategy[int]:
    """Half of the time an address that the direction allows, the rest from elsewhere."""
    return st.one_of(
        st.sampled_from(good).map(lambda a: int(IPv4Address(a))),
        st.sampled_from(good).map(lambda a: int(IPv4Address(a))),
        st.sampled_from(_OTHER_ADDRESSES).map(lambda a: int(IPv4Address(a))),
        st.integers(0, 2**32 - 1),
    )


@st.composite
def ip_packets(draw: st.DrawFn, sources: Sequence[str], destinations: Sequence[str]) -> bytes:
    """An IPv4 packet that is sound, or damaged in one place. `sources` and `destinations` are the
    addresses that the direction under test allows, so that a good share of the packets passes."""
    source, destination = draw(_address(sources)), draw(_address(destinations))
    size = draw(
        st.one_of(
            st.sampled_from([20, 21, 28, 40, 100, MTU - 1, MTU, MTU + 1, 1500]),
            st.integers(20, 1500),
        )
    )
    damage = draw(
        st.sampled_from(
            ["none"] * 6 + ["version", "ihl", "options", "total length", "cut", "pad", "byte"]
        )
    )
    header_length = 24 if damage == "options" else 20
    size = max(size, header_length)
    first = 0x40 | header_length // 4
    total = size
    if damage == "version":
        first = draw(st.integers(0, 15)) << 4 | 5
    elif damage == "ihl":
        first = 0x40 | draw(st.integers(0, 15))
    elif damage == "total length":
        total = draw(st.sampled_from([0, 19, 20, size - 1, size + 1, MTU, MTU + 1, 65535]))
    head = struct.pack("!BBHHHBBHII", first, 0, total, 0, 0, 64, 1, 0, source, destination)
    packet = bytearray(head + bytes(header_length - 20) + bytes(size - header_length))
    if damage == "cut":
        del packet[draw(st.integers(1, len(packet) - 1)) :]
    elif damage == "pad":
        packet += bytes(draw(st.integers(1, 40)))
    elif damage == "byte":
        packet[draw(st.integers(0, 19))] = draw(st.integers(0, 255))
    return bytes(packet)


def _any_data() -> st.SearchStrategy[bytes]:
    return st.binary(min_size=20, max_size=200)  # not meant to be a packet at all


def plain_packet(source: str, destination: str, size: int = 40) -> bytes:
    """A sound IPv4 packet (version 4, no options, the length that it says, ICMP). Whether a rule
    passes it depends on the two addresses only."""
    head = struct.pack(
        "!BBHHHBBHII",
        0x45,
        0,
        size,
        0,
        0,
        64,
        1,
        0,
        int(IPv4Address(source)),
        int(IPv4Address(destination)),
    )
    return head + bytes(size - 20)


# ---- frames and streams --------------------------------------------------------------------


def _good_frames(packets: st.SearchStrategy[bytes]) -> st.SearchStrategy[bytes]:
    """Frames that follow the protocol after the login. What is in the DATA frames may break the
    packet rules, which is not a violation: the packet is dropped and counted."""
    return st.one_of(
        packets.map(data_frame),
        packets.map(data_frame),
        packets.map(data_frame),
        _any_data().map(data_frame),
        st.just(raw_frame(FrameType.KEEPALIVE, b"")),
    )


_WELCOME_PAYLOAD = struct.pack(
    "!B4sB4sH", 1, bytes([10, 10, 10, 2]), 24, bytes([10, 10, 10, 1]), MTU
)


def _weird_frames() -> st.SearchStrategy[bytes]:
    """One frame that the protocol forbids after the login, in one of seven ways. The second
    WELCOME of the right length is here for the case behind a CLOSE, where it must not matter; as
    a violation it is reached by the scenario "welcome" of frame_streams()."""
    unknown = st.integers(0, 255).filter(lambda kind: kind not in _PROTOCOL_TYPES)
    wrong_data_size = st.one_of(
        st.binary(max_size=19), st.binary(min_size=1501, max_size=1600)
    )  # 20 to 1500 is right
    return st.one_of(
        st.builds(raw_frame, unknown, st.binary(max_size=50)),
        wrong_data_size.map(data_frame),
        st.sampled_from([_WELCOME_PAYLOAD, bytes(12)]).map(
            lambda payload: raw_frame(FrameType.WELCOME, payload)  # a second WELCOME
        ),
        st.binary(max_size=30)
        .filter(lambda p: len(p) != 12)
        .map(lambda p: raw_frame(FrameType.WELCOME, p)),
        st.binary(min_size=1, max_size=5).map(lambda p: raw_frame(FrameType.KEEPALIVE, p)),
        st.one_of(
            st.just(b""),
            st.binary(min_size=2, max_size=4),
            st.integers(0, 255).filter(lambda r: r not in _REASONS).map(lambda r: bytes([r])),
        ).map(lambda p: raw_frame(FrameType.CLOSE, p)),
        # The length field says one thing and the bytes behind it are another.
        st.builds(
            raw_frame,
            st.integers(1, 4),
            st.binary(max_size=40),
            st.integers(0, 65535),
        ),
    )


def _second_welcome() -> st.SearchStrategy[bytes]:
    """A WELCOME with the right length of 12 bytes, so that the decoder accepts it. Only the rule of
    the link refuses it: there is one WELCOME, at the login."""
    return st.one_of(
        st.just(_WELCOME_PAYLOAD),
        st.just(bytes(12)),
        st.binary(min_size=12, max_size=12),
    ).map(lambda payload: raw_frame(FrameType.WELCOME, payload))


def _close_frames() -> st.SearchStrategy[bytes]:
    return st.sampled_from(_REASONS).map(lambda reason: raw_frame(FrameType.CLOSE, bytes([reason])))


@st.composite
def frame_streams(draw: st.DrawFn, sources: Sequence[str], destinations: Sequence[str]) -> bytes:
    """Up to six good frames, and then by scenario (3 parts in 13 each, "both" 1 part): nothing else
    ("clean"), one frame that the protocol forbids at a random place ("weird"), a valid CLOSE at a
    random place with good frames, and sometimes a forbidden one, behind it ("close", "both"), or a
    second WELCOME of the right length at a random place and no CLOSE ("welcome")."""
    frames = draw(st.lists(_good_frames(ip_packets(sources, destinations)), max_size=6))
    scenario = draw(
        st.sampled_from(["clean"] * 3 + ["weird"] * 3 + ["close"] * 3 + ["both"] + ["welcome"] * 3)
    )
    if scenario == "welcome":
        frames.insert(draw(st.integers(0, len(frames))), draw(_second_welcome()))
    if scenario in ("weird", "both"):
        frames.insert(draw(st.integers(0, len(frames))), draw(_weird_frames()))
    if scenario in ("close", "both"):
        frames.insert(draw(st.integers(0, len(frames))), draw(_close_frames()))
    return b"".join(frames)


@st.composite
def raw_streams(draw: st.DrawFn, sources: Sequence[str], destinations: Sequence[str]) -> bytes:
    """Bytes without a guarantee that they are frames: noise; a type byte and then noise (often a
    length that promises more than arrives); a good stream that is cut off at any byte; and a good
    stream with one to three bytes replaced at random places (a type, a length, an address)."""
    which = draw(st.sampled_from(["noise", "typed noise", "cut", "cut", "mutated", "mutated"]))
    if which == "noise":
        return draw(st.binary(max_size=300))
    if which == "typed noise":
        return bytes([draw(st.integers(0, 6))]) + draw(st.binary(max_size=2000))
    stream = draw(frame_streams(sources, destinations))
    if which == "cut":
        return stream[: draw(st.integers(0, len(stream)))]
    damaged = bytearray(stream)
    for _ in range(draw(st.integers(1, 3)) if damaged else 0):
        damaged[draw(st.integers(0, len(damaged) - 1))] = draw(st.integers(0, 255))
    return bytes(damaged)


def every_kind(source: str, destination: str) -> dict[str, bytes]:
    """One fixed stream for each kind of end that a guard demands, under the name that Seen gives
    to the kind. `source` and `destination` are addresses that the direction under test allows.

    The streams are the plainest form of each kind, with a good packet in front, and where the
    rules say that frames behind the end are not handled, with one behind it as well: whoever
    handles that one writes a packet too many, and the example finds it every time.
    """
    good = data_frame(plain_packet(source, destination))
    kinds = {
        # The decoder refuses the whole read, also the good packet in front of the unknown type.
        "violation-framing": good + raw_frame(0x63, b"") + good,
        "violation-welcome": good + raw_frame(FrameType.WELCOME, _WELCOME_PAYLOAD) + good,
        "open-complete": good * 12 + raw_frame(FrameType.KEEPALIVE, b""),
        # A DATA frame that promises 1000 bytes and has 10, with whatever the test sends behind it.
        "open-cut": good * 2 + struct.pack("!BH", FrameType.DATA, 1000) + bytes(10),
    }
    for reason in CloseReason:
        kinds[f"close-{reason.name}"] = good + raw_frame(FrameType.CLOSE, bytes([reason])) + good
    return kinds


def examples_of[F: Callable[..., object]](kinds: Mapping[str, bytes]) -> Callable[[F], F]:
    """The decorator that adds each of the streams to a test as an explicit example, so that it
    runs in every run, before the random ones."""

    def decorate(test: F) -> F:
        for stream in kinds.values():
            test = example(stream=stream)(test)
        return test

    return decorate


def assert_every_kind_was_seen(seen: Seen, kinds: Mapping[str, bytes]) -> None:
    """The guard against a test that proves nothing, for the kinds that have a fixed example."""
    missing = [kind for kind in kinds if not seen.count(kind)]
    assert not missing, f"the examples did not reach {missing}: {seen}"


# ---- the oracle ----------------------------------------------------------------------------


@dataclass(frozen=True)
class Outcome:
    """What a program that follows the rules does with a stream.

    kind: "violation" (the session ends with a protocol error), "close" (the peer ended it with a
    valid CLOSE; `reason` is its reason) or "open" (nothing ends it). violation says which one:
    "framing" (the decoder refuses the stream, which discards the frames of the same read, so that
    nothing of it is written) or "welcome" (a WELCOME of the right length that the link refuses:
    the frames in front of it were handled, those behind it are not). written: the packets that
    reach the TUN device, in order; for a "framing" violation these are the most that may reach it.
    complete: an open stream ends at the end of a frame, so a frame that is sent next is read as
    a frame.
    """

    kind: str
    written: list[bytes]
    reason: CloseReason | None
    complete: bool
    violation: str | None = None


def reference(stream: bytes, allowed: PacketRule) -> Outcome:
    frames = reference_decode(stream)  # None: the stream must be refused
    if frames is None:
        return Outcome("violation", [], None, False, "framing")
    written: list[bytes] = []
    for kind, payload in frames:
        if kind is FrameType.DATA and allowed.check(payload) is None:
            written.append(payload)
        elif kind is FrameType.CLOSE:
            return Outcome("close", written, CloseReason(payload[0]), False)
        elif kind is FrameType.WELCOME:  # only one, at the login
            return Outcome("violation", written, None, False, "welcome")
    consumed = sum(3 + len(payload) for _, payload in frames)
    return Outcome("open", written, None, consumed == len(stream))


def assert_sound(allowed: PacketRule, written: Sequence[bytes]) -> None:
    """Every packet that reached the TUN device is one that the rules allow: it passes the rule,
    and by plain arithmetic it is IPv4 without options, as long as it says, from the right
    source to a permitted destination and not larger than the MTU."""
    for packet in written:
        assert allowed.check(packet) is None, (
            f"a packet reached the device that the rule refuses: {packet.hex()}"
        )
        explain_acceptance(allowed, packet)


@dataclass
class Seen:
    """What the examples of one test covered, so that a test that passes proves something: how
    often each kind of end was met ("violation-framing", "violation-welcome", "close-SHUTDOWN",
    "open-complete", "open-cut", ...), and how many packets reached the TUN device."""

    kinds: Counter[str] = field(default_factory=Counter)
    packets_written: int = 0

    def record(self, want: Outcome, written: Sequence[bytes]) -> None:
        name = want.kind
        if want.violation is not None:
            name += f"-{want.violation}"
        elif want.reason is not None:
            name += f"-{want.reason.name}"
        elif want.kind == "open":
            name += "-complete" if want.complete else "-cut"
        self.kinds[name] += 1
        self.packets_written += len(written)

    def count(self, prefix: str) -> int:
        return sum(n for name, n in self.kinds.items() if name.startswith(prefix))
