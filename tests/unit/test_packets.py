"""Unit tests of busvpn.packets: the decision about every single IP packet.

The kernel accepts nearly anything on write() to a TUN device, and the peer can send any bytes
after its certificate was accepted, so each rule here has a negative test that checks the reason
for the drop. D29 (IPv4 only) and the trust table in README.md, "Gdzie zapadają decyzje o
zaufaniu", are the sources.
"""

import struct
from ipaddress import IPv4Address, IPv4Network

import pytest
from hypothesis import given, settings
from hypothesis import strategies as st

from busvpn.packets import Drop, PacketRule

CLIENT = "10.10.10.2"
SERVER = "10.10.10.1"
LAN = IPv4Network("10.10.20.0/24")
TUNNEL = IPv4Network("10.10.10.0/24")
MTU = 1400

# The four ways the rule is used (README.md, "Gdzie zapadają decyzje o zaufaniu").
# Server, from the client: the source is exactly the assigned address.
SERVER_FROM_CLIENT = PacketRule(
    (IPv4Network(f"{CLIENT}/32"),), (LAN, IPv4Network(f"{SERVER}/32")), MTU
)
# Server, towards the client: the reverse.
SERVER_TO_CLIENT = PacketRule(
    (LAN, IPv4Network(f"{SERVER}/32")), (IPv4Network(f"{CLIENT}/32"),), MTU
)
# Client, towards the server: its own address as source, a configured VPN network as destination.
CLIENT_TO_SERVER = PacketRule((IPv4Network(f"{CLIENT}/32"),), (LAN, TUNNEL), MTU)
# Client, from the server: the reverse.
CLIENT_FROM_SERVER = PacketRule((LAN, TUNNEL), (IPv4Network(f"{CLIENT}/32"),), MTU)


def checksum(header: bytes) -> int:
    """The Internet checksum of RFC 1071, so that test packets are real ones."""
    total = sum(struct.unpack(f"!{len(header) // 2}H", header))
    while total > 0xFFFF:
        total = (total & 0xFFFF) + (total >> 16)
    return ~total & 0xFFFF


def ipv4_packet(
    source: str,
    destination: str,
    *,
    payload: int = 64,
    options: bytes = b"",
    version: int = 4,
    ihl: int | None = None,
    total_length: int | None = None,
    header_checksum: int | None = None,
) -> bytes:
    """A packet field by field. ihl and total_length can be made to lie about the real packet."""
    header_size = 20 + len(options)
    real_length = header_size + payload
    fields = (
        version << 4 | (ihl if ihl is not None else header_size // 4),
        0,  # type of service
        real_length if total_length is None else total_length,
        0,  # identification
        0,  # flags and fragment offset
        64,  # TTL
        1,  # protocol: ICMP
        0,  # header checksum, filled in below
        IPv4Address(source).packed,
        IPv4Address(destination).packed,
    )
    header = struct.pack("!BBHHHBBH4s4s", *fields) + options
    if header_checksum is None:
        header_checksum = checksum(header)
    header = header[:10] + struct.pack("!H", header_checksum) + header[12:]
    return header + bytes(payload)


GOOD = ipv4_packet(CLIENT, "10.10.20.2")


# --- the four uses of the rule: what is allowed ---


@pytest.mark.parametrize(
    ("rule", "source", "destination"),
    [
        (SERVER_FROM_CLIENT, CLIENT, "10.10.20.2"),  # client to a host in the LAN
        (SERVER_FROM_CLIENT, CLIENT, SERVER),  # client to the server's tunnel address
        (SERVER_TO_CLIENT, "10.10.20.2", CLIENT),  # reply from the LAN
        (SERVER_TO_CLIENT, SERVER, CLIENT),  # reply from the server itself
        (CLIENT_TO_SERVER, CLIENT, "10.10.20.2"),
        (CLIENT_TO_SERVER, CLIENT, SERVER),
        (CLIENT_FROM_SERVER, "10.10.20.2", CLIENT),
        (CLIENT_FROM_SERVER, SERVER, CLIENT),
    ],
)
def test_the_traffic_the_tunnel_is_for_is_allowed(
    rule: PacketRule, source: str, destination: str
) -> None:
    assert rule.check(ipv4_packet(source, destination)) is None


def test_a_network_includes_its_first_and_last_address_and_nothing_beside_it() -> None:
    for destination, expected in [
        ("10.10.19.255", Drop.BAD_DESTINATION),
        ("10.10.20.0", None),
        ("10.10.20.255", None),
        ("10.10.21.0", Drop.BAD_DESTINATION),
    ]:
        assert SERVER_FROM_CLIENT.check(ipv4_packet(CLIENT, destination)) is expected, destination


# --- a spoofed source (D12/D13: identity decides the address; R6) ---


@pytest.mark.parametrize(
    "source",
    [
        "10.10.10.3",  # another tunnel address: one client impersonating another
        SERVER,  # the server's own tunnel address
        "10.10.20.2",  # a host of the LAN
        "192.168.56.10",  # the server's public address
        "8.8.8.8",
        "127.0.0.1",
        "0.0.0.0",
        "255.255.255.255",
    ],
)
def test_the_server_drops_a_source_other_than_the_assigned_address(source: str) -> None:
    assert SERVER_FROM_CLIENT.check(ipv4_packet(source, "10.10.20.2")) is Drop.BAD_SOURCE


def test_the_assigned_address_is_matched_exactly_not_as_a_prefix() -> None:
    for neighbour in ("10.10.10.1", "10.10.10.3", "10.10.10.34", "10.10.10.130"):
        packet = ipv4_packet(neighbour, "10.10.20.2")
        assert SERVER_FROM_CLIENT.check(packet) is Drop.BAD_SOURCE, neighbour


# --- a forbidden destination ---


@pytest.mark.parametrize(
    "destination",
    [
        "10.10.30.5",  # another network behind the server
        "192.168.56.10",  # the server's public address
        "10.10.10.3",  # another tunnel address
        CLIENT,  # the client itself
        "127.0.0.1",  # the server's loopback
        "8.8.8.8",
        "255.255.255.255",
        "224.0.0.1",
    ],
)
def test_the_server_drops_a_destination_outside_the_lan_and_its_own_tunnel_address(
    destination: str,
) -> None:
    assert SERVER_FROM_CLIENT.check(ipv4_packet(CLIENT, destination)) is Drop.BAD_DESTINATION


def test_the_server_drops_what_comes_from_a_network_it_does_not_serve() -> None:
    # Towards the client: only the LAN and the server may be the source.
    assert SERVER_TO_CLIENT.check(ipv4_packet("10.10.30.5", CLIENT)) is Drop.BAD_SOURCE


def test_the_server_drops_a_reply_for_another_address_than_the_clients() -> None:
    assert SERVER_TO_CLIENT.check(ipv4_packet("10.10.20.2", "10.10.10.3")) is Drop.BAD_DESTINATION


def test_the_client_drops_packets_that_do_not_claim_to_come_from_a_vpn_network() -> None:
    assert CLIENT_FROM_SERVER.check(ipv4_packet("8.8.8.8", CLIENT)) is Drop.BAD_SOURCE


def test_the_client_drops_packets_that_are_not_for_its_own_address() -> None:
    assert CLIENT_FROM_SERVER.check(ipv4_packet("10.10.20.2", "10.10.10.9")) is Drop.BAD_DESTINATION


def test_the_client_does_not_send_a_packet_with_a_foreign_source_or_to_a_foreign_network() -> None:
    # What leaves tun0 on the client must have the client's own address and go to a VPN network.
    assert CLIENT_TO_SERVER.check(ipv4_packet("10.10.10.9", "10.10.20.2")) is Drop.BAD_SOURCE
    assert CLIENT_TO_SERVER.check(ipv4_packet(CLIENT, "8.8.8.8")) is Drop.BAD_DESTINATION


# --- not IPv4 (D29) ---


def ipv6_packet(payload: int = 8) -> bytes:
    """An IPv6 header (40 bytes) with a payload, like the router solicitation the kernel sends."""
    header = struct.pack("!IHBB16s16s", 6 << 28, payload, 58, 255, bytes(16), bytes(16))
    return header + bytes(payload)


def test_an_ipv6_packet_is_dropped_as_not_ipv4() -> None:
    assert SERVER_FROM_CLIENT.check(ipv6_packet()) is Drop.NOT_IPV4
    assert CLIENT_TO_SERVER.check(ipv6_packet()) is Drop.NOT_IPV4


def test_an_ipv6_packet_that_is_cut_off_is_still_just_not_ipv4() -> None:
    assert SERVER_FROM_CLIENT.check(ipv6_packet()[:2]) is Drop.NOT_IPV4
    assert SERVER_FROM_CLIENT.check(b"\x60") is Drop.NOT_IPV4


@pytest.mark.parametrize("version", [0, 1, 2, 3, 5, 6, 7, 8, 15])
def test_every_version_other_than_4_is_not_ipv4(version: int) -> None:
    # Also if the rest of the packet looks like a perfect IPv4 packet.
    assert SERVER_FROM_CLIENT.check(ipv4_packet(CLIENT, "10.10.20.2", version=version)) is (
        Drop.NOT_IPV4
    )


# --- the header length (IHL) and IP options ---


@pytest.mark.parametrize("ihl", [0, 1, 4])
def test_a_header_length_below_20_bytes_is_malformed(ihl: int) -> None:
    packet = ipv4_packet(CLIENT, "10.10.20.2", ihl=ihl)
    assert SERVER_FROM_CLIENT.check(packet) is Drop.MALFORMED


def test_a_header_length_beyond_the_end_of_the_packet_is_malformed() -> None:
    # IHL 15 means a 60-byte header; the packet has 28 bytes.
    packet = ipv4_packet(CLIENT, "10.10.20.2", payload=8, ihl=15)
    assert len(packet) == 28
    assert SERVER_FROM_CLIENT.check(packet) is Drop.MALFORMED


def test_a_header_with_options_is_dropped_for_its_own_reason() -> None:
    nops = b"\x01\x01\x01\x00"  # three "no operation" and an "end of options"
    packet = ipv4_packet(CLIENT, "10.10.20.2", options=nops)
    assert packet[0] == 0x46  # version 4, header length 6 words
    assert SERVER_FROM_CLIENT.check(packet) is Drop.IP_OPTIONS


def test_a_loose_source_route_is_dropped_even_though_its_destination_field_is_allowed() -> None:
    # Option 131 (loose source route): length 7, pointer 4, one address, padded with a NOP.
    # The destination field names the server, but the packet is to be sent on to 10.10.30.5.
    route = b"\x83\x07\x04" + IPv4Address("10.10.30.5").packed + b"\x01"
    packet = ipv4_packet(CLIENT, SERVER, options=route)
    assert SERVER_FROM_CLIENT.check(packet) is Drop.IP_OPTIONS


def test_the_largest_header_with_options_is_dropped_as_options() -> None:
    packet = ipv4_packet(CLIENT, "10.10.20.2", options=bytes(40))
    assert packet[0] == 0x4F
    assert SERVER_FROM_CLIENT.check(packet) is Drop.IP_OPTIONS


def test_ihl_is_checked_before_the_options_rule_so_a_liar_is_malformed_not_optioned() -> None:
    assert SERVER_FROM_CLIENT.check(ipv4_packet(CLIENT, "10.10.20.2", payload=0, ihl=6)) is (
        Drop.MALFORMED
    )


# --- total length against the real length ---


@pytest.mark.parametrize("size", [0, 1, 2, 19])
def test_a_packet_too_short_to_hold_a_header_is_malformed(size: int) -> None:
    # The kernel would take the two bytes b"E\x00" as far as write() is concerned.
    assert SERVER_FROM_CLIENT.check(GOOD[:size]) is Drop.MALFORMED


def test_a_packet_shorter_than_its_total_length_is_malformed() -> None:
    assert SERVER_FROM_CLIENT.check(GOOD[:-1]) is Drop.MALFORMED
    assert SERVER_FROM_CLIENT.check(GOOD[:20]) is Drop.MALFORMED  # only the header arrived


def test_a_packet_longer_than_its_total_length_is_malformed_not_trimmed() -> None:
    # Decision: no padding. The kernel would ignore the extra bytes, but then different readers
    # (a firewall, a capture, the receiving stack) could cut the packet at different places.
    assert SERVER_FROM_CLIENT.check(GOOD + b"\x00") is Drop.MALFORMED
    assert SERVER_FROM_CLIENT.check(GOOD + bytes(46)) is Drop.MALFORMED  # Ethernet-style padding


@pytest.mark.parametrize("total_length", [0, 19, 20, 83, 85, 65535])
def test_a_total_length_that_does_not_match_the_real_length_is_malformed(
    total_length: int,
) -> None:
    packet = ipv4_packet(CLIENT, "10.10.20.2", total_length=total_length)  # really 84 bytes
    assert SERVER_FROM_CLIENT.check(packet) is Drop.MALFORMED


# --- MTU ---


def test_a_packet_of_exactly_the_mtu_passes_and_one_byte_more_is_too_large() -> None:
    assert SERVER_FROM_CLIENT.check(ipv4_packet(CLIENT, "10.10.20.2", payload=MTU - 20)) is None
    packet = ipv4_packet(CLIENT, "10.10.20.2", payload=MTU - 20 + 1)
    assert SERVER_FROM_CLIENT.check(packet) is Drop.TOO_LARGE


def test_the_largest_possible_ip_packet_is_too_large() -> None:
    packet = ipv4_packet(CLIENT, "10.10.20.2", payload=65535 - 20)
    assert len(packet) == 65535
    assert SERVER_FROM_CLIENT.check(packet) is Drop.TOO_LARGE


def test_the_mtu_of_the_rule_is_the_limit_not_a_fixed_number() -> None:
    small = PacketRule((IPv4Network(f"{CLIENT}/32"),), (LAN,), 576)
    assert small.check(ipv4_packet(CLIENT, "10.10.20.2", payload=576 - 20)) is None
    assert small.check(ipv4_packet(CLIENT, "10.10.20.2", payload=577 - 20)) is Drop.TOO_LARGE


@pytest.mark.parametrize("mtu", [0, 575, 1501, 65535])
def test_a_rule_with_an_mtu_that_cannot_fit_into_a_frame_cannot_be_built(mtu: int) -> None:
    with pytest.raises(ValueError, match=f"MTU {mtu} is not between 576 and 1500"):
        PacketRule((), (), mtu)


# --- which reason wins when several apply ---


def test_not_ipv4_wins_over_every_other_reason() -> None:
    packet = ipv4_packet("8.8.8.8", "8.8.4.4", version=6, total_length=7, ihl=2)
    assert SERVER_FROM_CLIENT.check(packet) is Drop.NOT_IPV4


def test_malformed_wins_over_a_bad_address() -> None:
    packet = ipv4_packet("8.8.8.8", "8.8.4.4", total_length=1000)
    assert SERVER_FROM_CLIENT.check(packet) is Drop.MALFORMED


def test_too_large_wins_over_a_bad_address() -> None:
    packet = ipv4_packet("8.8.8.8", "8.8.4.4", payload=2000)
    assert SERVER_FROM_CLIENT.check(packet) is Drop.TOO_LARGE


def test_bad_source_wins_over_bad_destination() -> None:
    assert SERVER_FROM_CLIENT.check(ipv4_packet("8.8.8.8", "8.8.4.4")) is Drop.BAD_SOURCE


# --- what is not checked, on purpose ---


def test_the_header_checksum_is_not_verified_here() -> None:
    # The kernel that receives the packet does it. This test only records the decision.
    packet = ipv4_packet(CLIENT, "10.10.20.2", header_checksum=0xBEEF)
    assert SERVER_FROM_CLIENT.check(packet) is None


def test_a_fragment_is_judged_by_its_addresses_like_any_other_packet() -> None:
    fragment = bytearray(GOOD)
    fragment[6:8] = b"\x20\x00"  # "more fragments" flag, offset 0
    assert SERVER_FROM_CLIENT.check(bytes(fragment)) is None
    spoofed = bytearray(ipv4_packet("10.10.10.3", "10.10.20.2"))
    spoofed[6:8] = b"\x00\x08"  # offset 8: a later fragment, the source is still checked
    assert SERVER_FROM_CLIENT.check(bytes(spoofed)) is Drop.BAD_SOURCE


def test_check_does_not_change_the_packet_and_gives_the_same_answer_twice() -> None:
    packet = bytearray(GOOD)
    before = bytes(packet)
    assert SERVER_FROM_CLIENT.check(bytes(packet)) is SERVER_FROM_CLIENT.check(bytes(packet))
    assert bytes(packet) == before


# --- the reasons as the status output shows them ---


def test_the_reasons_read_as_plain_words() -> None:
    assert [str(reason) for reason in Drop] == [
        "not IPv4",
        "malformed",
        "IP options",
        "too large",
        "bad source",
        "bad destination",
        "refused by the kernel",
    ]


def test_a_rule_cannot_be_changed_after_creation() -> None:
    with pytest.raises(AttributeError):
        SERVER_FROM_CLIENT.mtu = 9000  # type: ignore[misc]


# --- properties ---

RULES = (SERVER_FROM_CLIENT, SERVER_TO_CLIENT, CLIENT_TO_SERVER, CLIENT_FROM_SERVER)


def addresses_near(networks: tuple[IPv4Network, ...]) -> st.SearchStrategy[str]:
    """Addresses inside the networks, just outside them, or anywhere: where a rule can go wrong."""
    network = st.sampled_from(networks)
    inside = network.flatmap(
        lambda net: st.integers(int(net.network_address), int(net.broadcast_address))
    )
    edge = network.flatmap(
        lambda net: st.sampled_from([int(net.network_address) - 1, int(net.broadcast_address) + 1])
    )
    anywhere = st.integers(0, 2**32 - 1)
    return st.one_of(inside, inside, edge, anywhere).map(lambda n: str(IPv4Address(n)))


@st.composite
def rule_and_damaged_packet(draw: st.DrawFn) -> tuple[PacketRule, bytes]:
    """A rule, and a packet that is good for it or nearly good: one change at most."""
    rule = draw(st.sampled_from(RULES))
    source = draw(addresses_near(rule.sources))
    destination = draw(addresses_near(rule.destinations))
    sizes = st.one_of(st.sampled_from([0, MTU - 21, MTU - 20, MTU - 19]), st.integers(0, 1500))
    packet = bytearray(ipv4_packet(source, destination, payload=draw(sizes)))
    damage = draw(
        st.sampled_from(
            ["none", "none", "header", "anywhere", "cut", "pad", "version", "ihl", "total length"]
        )
    )
    if damage == "ihl":
        packet[0] = 0x40 | draw(st.integers(0, 15))
    elif damage == "total length":
        wrong = [0, 19, 20, len(packet) - 1, len(packet) + 1, MTU, MTU + 1, 65535]
        packet[2:4] = struct.pack("!H", draw(st.sampled_from(wrong)))
    elif damage == "header":
        packet[draw(st.integers(0, 19))] = draw(st.integers(0, 255))
    elif damage == "anywhere":
        packet[draw(st.integers(0, len(packet) - 1))] = draw(st.integers(0, 255))
    elif damage == "cut":
        # Mostly keep the whole header, so that the length check is what has to catch it.
        del packet[draw(st.integers(min(20, len(packet) - 1), len(packet) - 1)) :]
    elif damage == "pad":
        packet += bytes(draw(st.integers(1, 50)))
    elif damage == "version":
        packet[0] = draw(st.integers(0, 15)) << 4 | (packet[0] & 0x0F)
    return rule, bytes(packet)


def explain_acceptance(rule: PacketRule, packet: bytes) -> None:
    """Assert, with the ipaddress module and no shortcuts, why this packet may pass."""
    assert packet[0] >> 4 == 4
    assert packet[0] & 0x0F == 5, "no options"
    assert int.from_bytes(packet[2:4], "big") == len(packet), "total length is the real length"
    assert 20 <= len(packet) <= rule.mtu
    source, destination = IPv4Address(packet[12:16]), IPv4Address(packet[16:20])
    assert any(source in net for net in rule.sources)
    assert any(destination in net for net in rule.destinations)


@settings(max_examples=500)
@given(case=rule_and_damaged_packet())
def test_whatever_the_rule_passes_is_a_sound_packet_to_allowed_addresses(
    case: tuple[PacketRule, bytes],
) -> None:
    rule, packet = case
    if rule.check(packet) is None:
        explain_acceptance(rule, packet)


@settings(max_examples=500)
@given(case=rule_and_damaged_packet())
def test_an_undamaged_sound_packet_is_never_refused_and_a_damaged_one_has_a_reason(
    case: tuple[PacketRule, bytes],
) -> None:
    # The other direction: a rule that refuses too much is as wrong as one that allows too much.
    rule, packet = case
    sound = (
        packet[0] >> 4 == 4
        and packet[0] & 0x0F == 5
        and len(packet) >= 20
        and int.from_bytes(packet[2:4], "big") == len(packet) <= rule.mtu
        and any(IPv4Address(packet[12:16]) in net for net in rule.sources)
        and any(IPv4Address(packet[16:20]) in net for net in rule.destinations)
    )
    assert (rule.check(packet) is None) == sound


@given(packet=st.binary(max_size=200))
def test_arbitrary_bytes_give_a_reason_and_never_an_exception(packet: bytes) -> None:
    assert SERVER_FROM_CLIENT.check(packet) is None or isinstance(
        SERVER_FROM_CLIENT.check(packet), Drop
    )


@given(
    source=st.integers(0, 255).map(lambda host: f"10.10.10.{host}"),
    destination=st.integers(0, 255).map(lambda host: f"10.10.20.{host}"),
    payload=st.integers(0, MTU - 20),
)
def test_every_sound_packet_to_the_lan_from_the_assigned_address_passes(
    source: str, destination: str, payload: int
) -> None:
    # Completeness: only the source decides here, so a rule that refuses too much fails this.
    packet = ipv4_packet(source, destination, payload=payload)
    expected = None if source == CLIENT else Drop.BAD_SOURCE
    assert SERVER_FROM_CLIENT.check(packet) is expected
