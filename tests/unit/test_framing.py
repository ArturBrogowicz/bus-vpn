"""Unit tests of busvpn.framing: frame format, decoder, WELCOME.

The decoder reads bytes from the network, so these tests care most about what it refuses and
that it refuses at once: the frame format (README.md, "Format ramki") says an unknown type or a
length that does not fit the type closes the session, and D29 and the project's rule (README.md,
"Gdzie zapadają decyzje o zaufaniu") say that nothing received is trusted.
"""

import struct
from ipaddress import IPv4Address, IPv4Interface
from typing import Any

import pytest
from hypothesis import given, settings
from hypothesis import strategies as st

from busvpn.framing import (
    MAX_DATA,
    MIN_DATA,
    CloseReason,
    Frame,
    FrameDecoder,
    FrameType,
    FramingError,
    Welcome,
    encode,
)

MAX_BUFFERED = 3 + MAX_DATA - 1  # the largest incomplete frame: header and all but one byte

WELCOME = Welcome(IPv4Interface("10.10.10.2/24"), IPv4Address("10.10.10.1"), 1400)

# A stream that uses every type, the smallest and the largest DATA frame, and an empty payload.
FRAMES: list[Frame] = [
    (FrameType.DATA, bytes(range(MIN_DATA))),
    (FrameType.KEEPALIVE, b""),
    (FrameType.WELCOME, WELCOME.pack()),
    (FrameType.DATA, bytes(i % 251 for i in range(MAX_DATA))),
    (FrameType.CLOSE, bytes([CloseReason.BUSY])),
    (FrameType.KEEPALIVE, b""),
    (FrameType.DATA, bytes(range(100, 100 + 64))),
]
STREAM = b"".join(encode(kind, payload) for kind, payload in FRAMES)


def header(kind: int, length: int) -> bytes:
    return struct.pack("!BH", kind, length)


def payload_of(kind: FrameType, length: int) -> bytes:
    """Some payload of that length that is valid in every way except possibly the length."""
    return b"\x01" * length if kind is FrameType.CLOSE else b"\x00" * length


def decodes(kind: FrameType, length: int) -> bool:
    try:
        FrameDecoder().feed(header(kind, length) + payload_of(kind, length))
    except FramingError:
        return False
    return True


def encodes(kind: FrameType, length: int) -> bool:
    try:
        encode(kind, payload_of(kind, length))
    except ValueError:
        return False
    return True


# --- wire format ---


def test_frame_is_type_then_length_big_endian_then_payload() -> None:
    packet = bytes(MAX_DATA)
    assert encode(FrameType.DATA, packet) == b"\x01\x05\xdc" + packet  # 0x05dc is 1500
    assert encode(FrameType.KEEPALIVE) == b"\x03\x00\x00"
    assert encode(FrameType.CLOSE, b"\x03") == b"\x04\x00\x01\x03"


@pytest.mark.parametrize("kind", list(FrameType))
def test_every_type_survives_encode_and_decode(kind: FrameType) -> None:
    payload = {
        FrameType.DATA: bytes(range(40)),
        FrameType.WELCOME: WELCOME.pack(),
        FrameType.KEEPALIVE: b"",
        FrameType.CLOSE: bytes([CloseReason.SHUTDOWN]),
    }[kind]
    assert FrameDecoder().feed(encode(kind, payload)) == [(kind, payload)]


# --- length rules per type (plan, frame format) ---

# (type, length, allowed): the edges of each rule and one value on each side of it.
LENGTH_CASES = [
    (FrameType.DATA, 0, False),
    (FrameType.DATA, MIN_DATA - 1, False),
    (FrameType.DATA, MIN_DATA, True),
    (FrameType.DATA, MAX_DATA, True),
    (FrameType.DATA, MAX_DATA + 1, False),
    (FrameType.DATA, 65535, False),
    (FrameType.WELCOME, 0, False),
    (FrameType.WELCOME, 11, False),
    (FrameType.WELCOME, 12, True),
    (FrameType.WELCOME, 13, False),
    (FrameType.KEEPALIVE, 0, True),
    (FrameType.KEEPALIVE, 1, False),
    (FrameType.CLOSE, 0, False),
    (FrameType.CLOSE, 1, True),
    (FrameType.CLOSE, 2, False),
]


@pytest.mark.parametrize(("kind", "length", "allowed"), LENGTH_CASES)
def test_decoder_accepts_exactly_the_lengths_of_the_type(
    kind: FrameType, length: int, allowed: bool
) -> None:
    if allowed:
        assert decodes(kind, length)
    else:
        with pytest.raises(FramingError, match=rf"{kind.name} frame with {length} payload bytes"):
            FrameDecoder().feed(header(kind, length) + payload_of(kind, length))


@pytest.mark.parametrize(("kind", "length", "allowed"), LENGTH_CASES)
def test_encoder_refuses_what_the_decoder_refuses_with_a_different_exception(
    kind: FrameType, length: int, allowed: bool
) -> None:
    # A frame we cannot send is a bug of ours (ValueError), not input from the peer
    # (FramingError). The two must stay apart so that a bug is not logged as an attack.
    if allowed:
        assert encodes(kind, length)
        return
    with pytest.raises(ValueError, match=rf"{kind.name} frame with {length} payload bytes") as info:
        encode(kind, payload_of(kind, length))
    assert not isinstance(info.value, FramingError)


@pytest.mark.parametrize("kind", list(FrameType))
def test_encoder_and_decoder_agree_on_every_length(kind: FrameType) -> None:
    # The rules are written once and used by both. This fails if they ever drift apart.
    for length in range(MAX_DATA + 3):
        assert encodes(kind, length) == decodes(kind, length), f"{kind.name} length {length}"


@pytest.mark.parametrize(
    ("kind", "length"), [(kind, length) for kind, length, allowed in LENGTH_CASES if not allowed]
)
def test_a_bad_length_is_refused_from_the_header_alone(kind: FrameType, length: int) -> None:
    # No waiting for a payload that may never come, and nothing kept in the buffer.
    decoder = FrameDecoder()
    with pytest.raises(FramingError):
        decoder.feed(header(kind, length))
    assert decoder.buffered == 0


@pytest.mark.parametrize("kind", [0, 5, 9, 255])
def test_an_unknown_type_is_refused_after_its_first_byte(kind: int) -> None:
    with pytest.raises(FramingError, match=rf"unknown frame type {kind}$"):
        FrameDecoder().feed(bytes([kind]))


def test_an_incomplete_header_of_a_good_type_is_waited_for() -> None:
    decoder = FrameDecoder()
    assert decoder.feed(b"\x01") == []
    assert decoder.feed(b"\x00") == []
    assert decoder.buffered == 2
    assert decoder.feed(b"\x14" + bytes(MIN_DATA)) == [(FrameType.DATA, bytes(MIN_DATA))]
    assert decoder.buffered == 0


def test_encoder_refuses_an_unknown_type() -> None:
    with pytest.raises(ValueError, match="not a valid FrameType"):
        encode(9)  # type: ignore[arg-type]


# --- CLOSE reasons ---


@pytest.mark.parametrize("reason", list(CloseReason))
def test_every_close_reason_is_accepted(reason: CloseReason) -> None:
    [(kind, payload)] = FrameDecoder().feed(encode(FrameType.CLOSE, bytes([reason])))
    assert kind is FrameType.CLOSE
    assert CloseReason(payload[0]) is reason


@pytest.mark.parametrize("value", [0, 5, 255])
def test_an_unknown_close_reason_is_refused_by_both_sides(value: int) -> None:
    # Everyone who reads a CLOSE can then use CloseReason(payload[0]) without a second check.
    with pytest.raises(FramingError, match=f"unknown reason {value}"):
        FrameDecoder().feed(header(FrameType.CLOSE, 1) + bytes([value]))
    with pytest.raises(ValueError, match=f"unknown reason {value}"):
        encode(FrameType.CLOSE, bytes([value]))


# --- cutting the stream anywhere ---


def test_one_frame_cut_at_every_byte_position() -> None:
    for kind, payload in FRAMES:
        frame = encode(kind, payload)
        for cut in range(len(frame) + 1):
            decoder = FrameDecoder()
            frames = decoder.feed(frame[:cut]) + decoder.feed(frame[cut:])
            assert frames == [(kind, payload)], f"{kind.name} cut at {cut}"
            assert decoder.buffered == 0


def test_a_stream_of_several_frames_cut_at_every_byte_position() -> None:
    for cut in range(len(STREAM) + 1):
        decoder = FrameDecoder()
        assert decoder.feed(STREAM[:cut]) + decoder.feed(STREAM[cut:]) == FRAMES, f"cut {cut}"
        assert decoder.buffered == 0


def test_a_stream_fed_one_byte_at_a_time() -> None:
    decoder = FrameDecoder()
    frames: list[Frame] = []
    for i in range(len(STREAM)):
        frames += decoder.feed(STREAM[i : i + 1])
        assert decoder.buffered <= MAX_BUFFERED
    assert frames == FRAMES
    assert decoder.buffered == 0


def test_several_frames_in_one_call_come_out_in_order() -> None:
    assert FrameDecoder().feed(STREAM) == FRAMES


def test_empty_input_changes_nothing() -> None:
    decoder = FrameDecoder()
    assert decoder.feed(b"") == []
    assert decoder.feed(STREAM[:2]) == []
    assert decoder.feed(b"") == []
    assert decoder.buffered == 2


def test_only_one_incomplete_frame_is_ever_buffered() -> None:
    frame = encode(FrameType.DATA, bytes(MAX_DATA))
    decoder = FrameDecoder()
    assert decoder.feed(frame[:-1]) == []
    assert decoder.buffered == MAX_BUFFERED
    assert decoder.feed(frame[-1:] + frame[:-1]) == [(FrameType.DATA, bytes(MAX_DATA))]
    assert decoder.buffered == MAX_BUFFERED


# --- after an error ---


def test_after_an_error_the_decoder_refuses_everything_and_keeps_nothing() -> None:
    decoder = FrameDecoder()
    with pytest.raises(FramingError, match="unknown frame type 9"):
        decoder.feed(b"\x09")
    # The stream cannot be resynchronised: a good frame afterwards must not be accepted.
    for data in (encode(FrameType.KEEPALIVE), b""):
        with pytest.raises(FramingError, match=r"the stream is broken: unknown frame type 9"):
            decoder.feed(data)
    assert decoder.buffered == 0


def test_an_error_empties_a_buffer_that_already_held_part_of_a_frame() -> None:
    decoder = FrameDecoder()
    assert decoder.feed(b"\x01\x00") == []  # the start of a DATA header
    assert decoder.buffered == 2
    with pytest.raises(FramingError, match="DATA frame with 0 payload bytes"):
        decoder.feed(b"\x00")  # length 0 completes the header and makes it invalid
    assert decoder.buffered == 0


def test_an_error_discards_the_frames_that_were_complete_before_it() -> None:
    decoder = FrameDecoder()
    with pytest.raises(FramingError, match="KEEPALIVE frame with 1 payload bytes"):
        decoder.feed(encode(FrameType.KEEPALIVE) + header(FrameType.KEEPALIVE, 1))
    assert decoder.buffered == 0


# --- properties ---


def valid_frames() -> st.SearchStrategy[Frame]:
    return st.one_of(
        st.tuples(st.just(FrameType.DATA), st.binary(min_size=MIN_DATA, max_size=400)),
        st.tuples(st.just(FrameType.WELCOME), st.binary(min_size=12, max_size=12)),
        st.tuples(st.just(FrameType.KEEPALIVE), st.just(b"")),
        st.tuples(st.just(FrameType.CLOSE), st.sampled_from(CloseReason).map(lambda r: bytes([r]))),
    )


@given(frames=st.lists(valid_frames(), max_size=8), data=st.data())
def test_any_sequence_of_valid_frames_survives_any_split(
    frames: list[Frame], data: st.DataObject
) -> None:
    stream = b"".join(encode(kind, payload) for kind, payload in frames)
    cuts = sorted(data.draw(st.lists(st.integers(0, len(stream)), max_size=12)))
    pieces = [stream[a:b] for a, b in zip([0, *cuts], [*cuts, len(stream)], strict=True)]
    decoder = FrameDecoder()
    received: list[Frame] = []
    for piece in pieces:
        received += decoder.feed(piece)
        assert decoder.buffered <= MAX_BUFFERED
    assert received == frames
    assert decoder.buffered == 0


# The rules once more, written out with plain numbers and no import from busvpn, so that a wrong
# constant in the decoder cannot also be a wrong constant in its test.
RULES = {1: (20, 1500), 2: (12, 12), 3: (0, 0), 4: (1, 1)}
REASONS = {1, 2, 3, 4}


def reference_decode(stream: bytes) -> list[Frame] | None:
    """What the decoder must return for this whole stream, or None if it must refuse it."""
    frames: list[Frame] = []
    pos = 0
    while pos < len(stream):
        if stream[pos] not in RULES:
            return None
        if len(stream) - pos < 3:
            break
        low, high = RULES[stream[pos]]
        length = stream[pos + 1] * 256 + stream[pos + 2]
        if not low <= length <= high:
            return None
        if len(stream) - pos - 3 < length:
            break
        payload = stream[pos + 3 : pos + 3 + length]
        if stream[pos] == 4 and payload[0] not in REASONS:
            return None
        frames.append((FrameType(stream[pos]), payload))
        pos += 3 + length
    return frames


@st.composite
def streams_and_cuts(draw: st.DrawFn) -> tuple[bytes, list[int]]:
    """Frame-like garbage: headers with plausible types and lengths, bodies of the right,
    a wrong or a random size, and some noise. Pure random bytes would nearly always start
    with an unknown type and never reach the code that waits for a payload."""
    pieces: list[bytes] = []
    for _ in range(draw(st.integers(0, 6))):
        kind = draw(st.one_of(st.sampled_from([1, 2, 3, 4]), st.integers(0, 6)))
        low, high = RULES.get(kind, (0, 0))
        # The edges of the rule of this type matter most: one below, the limits, one above.
        length = draw(
            st.one_of(
                st.sampled_from([max(low - 1, 0), low, high, high + 1]), st.integers(0, 65535)
            )
        )
        body_size = draw(st.one_of(st.just(min(length, 2500)), st.integers(0, 2500)))
        fill = draw(st.integers(0, 6))  # small, so that CLOSE bodies are valid or just invalid
        pieces.append(header(kind, length) + bytes([fill]) * body_size)
        if draw(st.booleans()):
            pieces.append(draw(st.binary(max_size=8)))
    stream = b"".join(pieces)
    cuts = sorted(draw(st.lists(st.integers(0, len(stream)), max_size=12)))
    return stream, cuts


@settings(max_examples=400)
@given(case=streams_and_cuts())
def test_arbitrary_streams_are_refused_exactly_when_the_reference_refuses_them(
    case: tuple[bytes, list[int]],
) -> None:
    stream, cuts = case
    pieces = [stream[a:b] for a, b in zip([0, *cuts], [*cuts, len(stream)], strict=True)]
    decoder = FrameDecoder()
    received: list[Frame] = []
    fed = 0
    for piece in pieces:
        fed += len(piece)
        # The reference sees all bytes so far. If it refuses them, the decoder has to refuse in
        # this very call: "as soon as type or length is invalid", not later and not never.
        must_refuse = reference_decode(stream[:fed]) is None
        try:
            received += decoder.feed(piece)
        except FramingError:  # any other exception fails the test
            assert must_refuse, "the decoder refused a stream that the reference accepts"
            assert decoder.buffered == 0
            with pytest.raises(FramingError):
                decoder.feed(b"")
            return
        assert not must_refuse, "the decoder accepted a stream that the reference refuses"
        assert decoder.buffered <= MAX_BUFFERED
    assert received == reference_decode(stream)


# --- WELCOME ---


def welcome_payload(
    version: int = 1,
    client: str = "10.10.10.2",
    prefix: int = 24,
    server: str = "10.10.10.1",
    mtu: int = 1400,
) -> bytes:
    return struct.pack(
        "!B4sB4sH",
        version,
        IPv4Address(client).packed,
        prefix,
        IPv4Address(server).packed,
        mtu,
    )


def test_welcome_wire_format() -> None:
    # version 1, client 10.10.10.2, prefix 24, server 10.10.10.1, MTU 0x0578
    assert WELCOME.pack() == bytes([1, 10, 10, 10, 2, 24, 10, 10, 10, 1, 0x05, 0x78])


def test_welcome_survives_pack_and_unpack() -> None:
    assert Welcome.unpack(WELCOME.pack()) == WELCOME


def test_welcome_travels_inside_a_frame() -> None:
    [(kind, payload)] = FrameDecoder().feed(encode(FrameType.WELCOME, WELCOME.pack()))
    assert kind is FrameType.WELCOME
    assert Welcome.unpack(payload) == WELCOME


@pytest.mark.parametrize("size", [0, 11, 13])
def test_welcome_of_the_wrong_size_is_refused(size: int) -> None:
    with pytest.raises(FramingError, match=rf"WELCOME frame with {size} payload bytes"):
        Welcome.unpack(bytes(size))


GOOD: dict[str, Any] = {"client": "10.10.10.2", "prefix": 24, "server": "10.10.10.1", "mtu": 1400}

# (id, changed fields, what the error message must say). Valid for unpack and for the constructor.
BAD_VALUES = [
    ("prefix too short", {"prefix": 15}, "prefix length 15"),
    ("prefix 0", {"prefix": 0}, "prefix length 0"),
    ("prefix /31", {"prefix": 31}, "prefix length 31"),
    ("prefix /32", {"prefix": 32}, "prefix length 32"),
    ("MTU below 576", {"mtu": 575}, "MTU 575"),
    ("MTU 0", {"mtu": 0}, "MTU 0"),
    ("MTU above 1500", {"mtu": 1501}, "MTU 1501"),
    ("MTU 65535", {"mtu": 65535}, "MTU 65535"),
    ("same address", {"server": "10.10.10.2"}, "same address"),
    ("other subnet", {"server": "10.10.11.1"}, "not in the subnet"),
    ("neighbour subnet", {"server": "10.10.9.255"}, "not in the subnet"),
    ("client is network", {"client": "10.10.10.0"}, "client address 10.10.10.0 is the network"),
    ("client is broadcast", {"client": "10.10.10.255"}, "client address .* broadcast"),
    ("server is network", {"server": "10.10.10.0"}, "server address 10.10.10.0 is the network"),
    ("server is broadcast", {"server": "10.10.10.255"}, "server address .* broadcast"),
    ("loopback", {"client": "127.0.0.2", "server": "127.0.0.3"}, "cannot belong"),
    ("multicast", {"client": "224.0.0.2", "server": "224.0.0.3"}, "cannot belong"),
    ("link local", {"client": "169.254.1.2", "server": "169.254.1.3"}, "cannot belong"),
    ("reserved", {"client": "240.0.0.2", "server": "240.0.0.3"}, "cannot belong"),
]
BAD_VALUE_PARAMS = [pytest.param(c, r, id=name) for name, c, r in BAD_VALUES]


@pytest.mark.parametrize(("changes", "reason"), BAD_VALUE_PARAMS)
def test_welcome_with_unusable_values_is_refused_for_its_own_reason(
    changes: dict[str, Any], reason: str
) -> None:
    # The client builds its TUN device from these values, so a size check alone is not enough.
    with pytest.raises(FramingError, match=reason):
        Welcome.unpack(welcome_payload(**{**GOOD, **changes}))


@pytest.mark.parametrize(("changes", "reason"), BAD_VALUE_PARAMS)
def test_the_server_cannot_build_a_bad_welcome_either(changes: dict[str, Any], reason: str) -> None:
    # Same rules in the constructor. A bad value there is a bug of ours: ValueError, not
    # FramingError, as with encode().
    fields = {**GOOD, **changes}
    address = IPv4Interface(f"{fields['client']}/{fields['prefix']}")
    with pytest.raises(ValueError, match=reason) as info:
        Welcome(address, IPv4Address(fields["server"]), fields["mtu"])
    assert not isinstance(info.value, FramingError)


@pytest.mark.parametrize("version", [0, 2, 255])
def test_welcome_of_another_protocol_version_is_refused(version: int) -> None:
    with pytest.raises(FramingError, match=f"protocol version {version}"):
        Welcome.unpack(welcome_payload(**{**GOOD, "version": version}))


@pytest.mark.parametrize("prefix", [33, 255])
def test_welcome_with_a_prefix_beyond_32_is_refused(prefix: int) -> None:
    with pytest.raises(FramingError, match="not a valid netmask"):
        Welcome.unpack(welcome_payload(**{**GOOD, "prefix": prefix}))


def test_welcome_is_accepted_at_the_edges_of_every_range() -> None:
    for prefix in (16, 30):
        assert Welcome.unpack(
            welcome_payload(client="10.10.0.2", server="10.10.0.1", prefix=prefix)
        )
    for mtu in (576, 1500):
        assert Welcome.unpack(welcome_payload(mtu=mtu)).mtu == mtu
    last_host = Welcome.unpack(welcome_payload(client="10.10.10.254", server="10.10.10.1"))
    assert last_host.address.ip == IPv4Address("10.10.10.254")


def welcome_is_valid(version: int, client: int, prefix: int, server: int, mtu: int) -> bool:
    """The rules for WELCOME once more, in plain integer arithmetic, as an independent oracle."""
    if version != 1 or not 16 <= prefix <= 30 or not 576 <= mtu <= 1500 or client == server:
        return False
    mask = (0xFFFFFFFF << (32 - prefix)) & 0xFFFFFFFF
    host_bits = ~mask & 0xFFFFFFFF
    if client & mask != server & mask:
        return False
    for address in (client, server):
        if address & host_bits in (0, host_bits):  # network or broadcast address
            return False
        loopback, link_local = address >> 24 == 127, address >> 16 == 0xA9FE
        multicast_or_reserved = address >> 28 >= 0xE
        if loopback or link_local or multicast_or_reserved:
            return False
    return True


@st.composite
def welcome_fields(draw: st.DrawFn) -> tuple[int, int, int, int, int]:
    """Mostly the lab's values, with one thing changed now and then."""
    others = [0x0A0A0000, 0x7F000000, 0xA9FE0100, 0xE0000000, 0xF0000000, 0xC0A80000]
    base = draw(st.one_of(st.just(0x0A0A0A00), st.just(0x0A0A0A00), st.sampled_from(others)))
    client = (base + draw(st.one_of(st.integers(1, 3), st.integers(250, 260)))) & 0xFFFFFFFF
    server = (client + draw(st.sampled_from([-1, 1, 1, 2, 0, 253, 254, 255, 256, -255]))) % 2**32
    version = draw(st.sampled_from([1, 1, 1, 1, 0, 2]))
    prefix = draw(st.one_of(st.just(24), st.integers(14, 34)))
    mtu = draw(st.sampled_from([575, 576, 1400, 1400, 1500, 1501]) | st.integers(0, 65535))
    return version, client, prefix, server, mtu


@settings(max_examples=500)
@given(fields=welcome_fields())
def test_unpack_accepts_exactly_the_welcomes_the_oracle_calls_valid(
    fields: tuple[int, int, int, int, int],
) -> None:
    version, client, prefix, server, mtu = fields
    payload = struct.pack("!BIBIH", version, client, prefix, server, mtu)
    try:
        welcome = Welcome.unpack(payload)
    except FramingError:
        assert not welcome_is_valid(*fields)
        return
    assert welcome_is_valid(*fields)
    assert welcome.pack() == payload  # nothing is lost or rewritten on the way


def test_welcome_cannot_be_changed_after_creation() -> None:
    with pytest.raises(AttributeError):
        WELCOME.mtu = 9000  # type: ignore[misc]
