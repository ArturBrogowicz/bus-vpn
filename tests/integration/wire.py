"""What somebody on the WAN sees: questions to ask of a finished capture (`harness.Pcap`).

Every function fails the test instead of returning an answer that could mean "I saw nothing
because there was nothing to see". The evidence script of T19 can use them as they are.
"""

import re

import pytest

from .tools import Pcap


def marker_frames(pcap: Pcap, marker: str) -> int:
    """How many frames contain the marker bytes. Zero means nothing without a positive control:
    ask the same of a capture at the other end of the tunnel."""
    assert re.fullmatch(r"[\w-]+", marker), (
        "a marker for a display filter has no special characters"
    )
    return pcap.count(f'frame contains "{marker}"')


def plaintext_handshake(pcap: Pcap) -> list[tuple[str, int]]:
    """(sender, type) of every TLS handshake message that is not encrypted, in order.
    In TLS 1.3 these are ClientHello (1) and ServerHello (2); the rest is encrypted."""
    messages = []
    for source, types in pcap.rows("tls.handshake", "ip.src", "tls.handshake.type"):
        messages += [(source, int(kind)) for kind in types.split(",")]
    return messages


def hello_versions(pcap: Pcap, hello: int) -> list[str]:
    """The TLS versions that a ClientHello (1) offers or that a ServerHello (2) chose."""
    rows = pcap.rows(f"tls.handshake.type=={hello}", "tls.handshake.extensions.supported_version")
    return [version for (versions,) in rows for version in versions.split(",")]


def server_hello_choice(pcap: Pcap) -> tuple[str, str]:
    """(key exchange group, cipher suite) that the server chose, as numbers: 4588 is
    X25519MLKEM768 and 0x1302 is TLS_AES_256_GCM_SHA384."""
    rows = pcap.rows(
        "tls.handshake.type==2",
        "tls.handshake.extensions_key_share_group",
        "tls.handshake.ciphersuite",
    )
    if len(rows) != 1:
        pytest.fail(f"expected one ServerHello in {pcap.path}, found {len(rows)}")
    group, cipher = rows[0]
    return group, cipher


def foreign_traffic(
    pcap: Pcap, client: str, server: str, port: int, until: float | None = None
) -> list[list[str]]:
    """The frames that are neither the TCP connection between the two addresses on `port`, nor the
    housekeeping that every interface does by itself (ARP, IPv6 neighbour and router discovery on
    the link, which never leaves it). What is left would be traffic that bypasses the tunnel.
    `until`: only frames captured up to that time (seconds since the epoch)."""
    rows = pcap.rows(
        "" if until is None else f"frame.time_epoch <= {until:.6f}",
        "frame.number",
        "eth.type",
        "ip.src",
        "ip.dst",
        "tcp.srcport",
        "tcp.dstport",
        "icmpv6.type",
        "ipv6.src",
        "ipv6.dst",
    )
    if not rows:
        pytest.fail(f"{pcap.path} is empty")
    foreign = []
    for row in rows:
        _, eth_type, src, dst, sport, dport, icmpv6, src6, dst6 = row
        connection = {src, dst} == {client, server} and str(port) in (sport, dport)
        arp = eth_type == "0x0806"
        # ICMPv6 (neighbour, router and multicast listener messages) from an address that only
        # exists on this link, to the link or a neighbour.
        discovery = (
            eth_type == "0x86dd"
            and icmpv6 != ""
            and (src6 == "::" or src6.startswith("fe80:"))
            and dst6.startswith(("ff02:", "fe80:"))
        )
        if not (connection or arp or discovery):
            foreign.append(row)
    return foreign


def echo_requests(pcap: Pcap, source: str, destination: str) -> int:
    """How many ICMP echo requests from `source` to `destination` are in the capture. Looks at
    the outer header only: an ICMP error quotes the packet that caused it, and a display filter
    would count that quotation as well."""
    count = 0
    for src, dst, kind in pcap.rows("icmp", "ip.src", "ip.dst", "icmp.type"):
        # With several values (outer and quoted) the first is the packet itself.
        if (src.split(",")[0], dst.split(",")[0], kind.split(",")[0]) == (source, destination, "8"):
            count += 1
    return count


# A packet with one of these addresses on the WAN is a leak: the two networks exist only behind the
# server and inside the tunnel, and what leaves the client for them must be inside TLS.
PRIVATE = "(ip.addr==10.10.10.0/24 || ip.addr==10.10.20.0/24)"
# What the TLS records of the tunnel are for an observer: encrypted application data. In TLS 1.3 the
# records of the handshake after ServerHello look the same, so this means "TLS traffic".
TLS_DATA = "tls.app_data"


def count_between(pcap: Pcap, display_filter: str, start: float | None, end: float | None) -> int:
    """How many frames match the filter and were captured from `start` until `end` (seconds since
    the epoch, time.time() of the same machine); None leaves that side open."""
    parts = [f"({display_filter})"]
    if start is not None:
        parts.append(f"frame.time_epoch >= {start:.6f}")
    if end is not None:
        parts.append(f"frame.time_epoch <= {end:.6f}")
    return pcap.count(" && ".join(parts))


def private_frames(pcap: Pcap, start: float | None = None, end: float | None = None) -> int:
    """Frames that name an address of the tunnel or of the LAN (also quoted in an ICMP error).
    Zero means nothing without a positive control: the same filter on a capture of tun0."""
    return count_between(pcap, PRIVATE, start, end)
