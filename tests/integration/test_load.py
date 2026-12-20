"""R6: the tunnel carries a lot of traffic in both directions without stalling or growing, and a
peer that stops reading does not make the sender grow.

There is no threshold for the speed: the lab shares one kernel and two CPUs between four busy
processes, so a number from here says nothing about a real network. What is tested is that data
keeps flowing, that the programs' memory stays bounded and that no packet is unaccounted for.
The speeds are recorded with record_property, for a look and for T20.
"""

import signal
import time
from collections.abc import Callable
from typing import NamedTuple

from .harness import SESSION_ENDED, TUNNEL_SERVER, Lab, Program, Tunnel, wait_until
from .tools import iperf_intervals, iperf_mbit, parse_iperf3, session_counters, thrown_away

Property = Callable[[str, object], None]  # the fixture record_property

SECONDS = 10

# How much the resident memory of a program may grow during the test, in KiB.
# What the design keeps per connection is small and fixed: an output buffer limited to 128 KiB
# (link.OUTPUT_LIMIT), a TLS record of at most 16 KiB, some tens of KiB inside OpenSSL. Measured
# here: about 1.1 MiB of growth over 30 s of load, on 25 MiB, mostly in the first seconds while
# Python's allocator settles. A buffer that grows with the traffic passes 8 MiB within a second
# at 700 Mbit/s (90 MB/s), and the programs move 2.5 GB in this test: 8 MiB means that less than
# one byte in 300 is kept, so a leak per packet would show. The limit on the output buffer is not
# seen here: while the peer keeps up, that buffer stays empty. The last test below covers it.
MEMORY_GROWTH_LIMIT_KIB = 8 * 1024

# The first interval of an iperf3 report, "0.00-1.00" on a quiet machine. With both processors busy
# iperf3 closes it a little later now and then ("0.00-1.01"), so the end is any time up to 2 s. The
# "1\." keeps out the summary line, whose interval is "0.00-10.01".
FIRST_INTERVAL = r"0\.00-(?:0\.9\d|1\.\d+)"

# The payload of the two pings: a small packet, and 1372 bytes, which with 28 bytes of headers
# is the largest packet that the MTU of 1400 allows.
SMALL, LARGE = 56, 1372


def assert_no_stall(intervals: dict[str, list[int]]) -> None:
    """iperf3 reports every half second. An interval without a byte is a stall of that long."""
    for direction, moved in intervals.items():
        assert len(moved) >= SECONDS * 2 - 2, f"{direction}: only {len(moved)} intervals"
        stalled = [number for number, count in enumerate(moved) if count == 0]
        assert not stalled, f"{direction}: no data in intervals {stalled} of {len(moved)}"


def assert_memory_bounded(programs: list[Program], baseline: dict[str, int]) -> None:
    for program in programs:
        growth = program.memory().peak_kib - baseline[program.name]
        assert growth <= MEMORY_GROWTH_LIMIT_KIB, (
            f"{program.name} grew by {growth} KiB since the load started "
            f"(limit {MEMORY_GROWTH_LIMIT_KIB} KiB)"
        )


def settle(lab: Lab, programs: list[Program]) -> dict[str, int]:
    """A few packets to warm the programs up, then their memory as the point of comparison.
    The peak is reset first: starting Python and the TLS context peaks above what follows."""
    lab.ping("client", TUNNEL_SERVER, count=20, interval=0.05)
    for program in programs:
        program.reset_peak()
    return {program.name: program.memory().rss_kib for program in programs}


class TunPackets(NamedTuple):
    """What the kernel counted at tun0. For a TUN device "rx" is what the program wrote into it
    and "tx" what the program read from it."""

    written: int
    read: int


def tun_packets(lab: Lab, node: str) -> TunPackets:
    stats = lab.link_stats(node, "tun0")
    return TunPackets(stats["rx"]["packets"], stats["tx"]["packets"])


def quiet_tun_packets(lab: Lab) -> dict[str, TunPackets]:
    """tun0 of both nodes once nothing moves any more: iperf3 has ended and its last ACKs have
    arrived. The client's device is gone when the client stops, so this is the last moment to read
    it; the programs' own counters are only printed at the end, and equal these because nothing
    arrives in between."""
    last: dict[str, TunPackets] = {}

    def probe() -> dict[str, TunPackets] | None:
        nonlocal last
        now = {node: tun_packets(lab, node) for node in ("client", "server")}
        quiet, last = now == last, now
        return now if quiet else None

    return wait_until("the packets at tun0 to stop", probe)


def assert_same_count(node: str, what: str, kernel: int, program: int) -> None:
    assert kernel == program, (
        f"{node}, {what}: the kernel counted {kernel} packets at tun0, the program {program}"
    )


def test_iperf3_in_both_directions_does_not_stall(
    lab: Lab, tunnel: Tunnel, record_property: Property
) -> None:
    """R6. Ten seconds each way: data in every half second, bounded memory, and counters that
    show that the bytes really went through the tunnel and that none got lost on the way."""
    server, client = tunnel
    lab.iperf3_server()
    baseline = settle(lab, [server, client])

    moved = {}
    for direction, extra in (("forward", []), ("reverse", ["-R"])):
        data = parse_iperf3(lab.iperf3_client(*extra, seconds=SECONDS))
        intervals = iperf_intervals(data)
        assert set(intervals) == {direction}
        assert_no_stall(intervals)
        assert_memory_bounded([server, client], baseline)
        moved[direction] = sum(intervals[direction])
        record_property(f"iperf3_{direction}_mbit_per_s", round(iperf_mbit(data)[direction]))

    at_tun0 = quiet_tun_packets(lab)
    assert client.stop(signal.SIGINT) == 0
    server.wait_for(SESSION_ENDED, timeout=10)
    to_server, from_server = session_counters(client)
    to_client, from_client = session_counters(server)
    # The guard against false success: iperf3 ran against 10.10.10.1, so its bytes must be in the
    # counters of the programs. They count whole IP packets, so they can only be larger.
    assert to_server.bytes >= moved["forward"] and from_server.bytes >= moved["reverse"]
    # Nothing invented, nothing lost between the programs: every packet that one side sent,
    # the other side either passed on or counted as dropped.
    assert from_client.seen == to_server.packets
    assert from_server.seen == to_client.packets
    # Nor between a program and the kernel. Both programs count a packet before they write it, so
    # a program that loses packets there would be repaired by the TCP inside the tunnel and
    # remain unseen above. What a program wrote is what the kernel received at tun0, and what it
    # read is what the kernel sent there (the packets of other kinds are counted as dropped, the
    # server also threw some away before the session).
    assert_same_count("client", "written", at_tun0["client"].written, from_server.packets)
    assert_same_count("client", "read", at_tun0["client"].read, to_server.seen)
    # The server's device outlives the session, so this one is read after it, and exactly.
    assert_same_count("server", "written", tun_packets(lab, "server").written, from_client.packets)
    assert_same_count(
        "server", "read", at_tun0["server"].read, to_client.seen + thrown_away(server)
    )


def test_mixed_traffic_in_both_directions_keeps_replies_coming(
    lab: Lab, tunnel: Tunnel, record_property: Property
) -> None:
    """R6. iperf3 sends and receives at full speed while two pings run next to it, one of small
    packets and one of packets as large as the MTU allows. The tunnel must keep answering them."""
    server, client = tunnel
    iperf_server = lab.iperf3_server()
    baseline = settle(lab, [server, client])

    load = lab.iperf3_client("--bidir", seconds=SECONDS)
    # The load is at speed when the iperf3 server has reported its first second. That is a
    # condition in its log (the server runs with --forceflush), not a pause.
    iperf_server.wait_for(rf"\[RX-S\]\s+{FIRST_INTERVAL}", timeout=10)
    # 350 pings at 50 a second take 7 s, inside the 10 s of the load.
    pings = {
        size: lab.start_ping("client", TUNNEL_SERVER, 350, size=size, interval=0.02)
        for size in (SMALL, LARGE)
    }
    for size, ping in pings.items():
        result = lab.ping_result(ping)
        # A reply may be lost when the kernel's queue of tun0 is full: that is how the tunnel
        # slows the senders down. What must not happen is a stall, so: no pause of a second, and
        # nearly all replies. (fq_codel on tun0 serves a sparse flow like a ping first.)
        assert result.loss <= 0.10, f"{size}-byte ping lost {result.loss:.0%}:\n{result.output}"
        assert result.longest_gap <= 1.0, f"{size}-byte ping: {result.longest_gap:.2f} s of silence"
        record_property(f"ping_{size}_lost_percent", round(result.loss * 100, 1))

    data = parse_iperf3(load)
    intervals = iperf_intervals(data)
    assert set(intervals) == {"forward", "reverse"}
    assert_no_stall(intervals)
    assert_memory_bounded([server, client], baseline)
    record_property("iperf3_bidir_mbit_per_s", {k: round(v) for k, v in iperf_mbit(data).items()})
    assert server.alive and client.alive


# How long the server is stopped in the test below: the length of a fault, not a wait for an event.
PAUSE_SECONDS = 3


def test_a_peer_that_stops_reading_does_not_make_the_sender_grow(
    lab: Lab, tunnel: Tunnel, record_property: Property
) -> None:
    """R6, link.py trap 4. The server is stopped while the client's iperf3 sends UDP at 1 Gbit/s.
    UDP does not slow down by itself, so only the bound on the client's output buffer keeps its
    memory flat: it stops reading tun0, and the kernel drops what the client does not take.
    (TCP would not show it: the window of the TCP inside the tunnel limits the buffer by itself.)"""
    server, client = tunnel
    iperf_server = lab.iperf3_server()
    baseline = settle(lab, [server, client])
    dropped_before = lab.link_stats("client", "tun0")["tx"]["dropped"]

    load = lab.iperf3_client("-u", "-b", "1G", "-l", "1300", seconds=PAUSE_SECONDS + 5)
    iperf_server.wait_for(rf"\]\s+{FIRST_INTERVAL}\s+sec", timeout=10)  # the datagrams arrive
    server.pause()
    time.sleep(PAUSE_SECONDS)
    # The guard against false success: the pressure was real, the client sent a lot and the kernel
    # dropped part of it at tun0. (Python is slower than iperf3 even without a pause, so this alone
    # does not prove the bound; the memory below does.)
    dropped = lab.link_stats("client", "tun0")["tx"]["dropped"] - dropped_before
    assert dropped > 0, "tun0 dropped nothing: the client kept all of it in memory, or sent none"
    assert_memory_bounded([client], baseline)
    record_property("udp_dropped_at_tun0_while_paused", dropped)
    server.resume()

    parse_iperf3(load)
    # Nothing broke: the same session carries pings again.
    wait_until(
        "an answer after the pause",
        lambda: lab.ping("client", TUNNEL_SERVER, count=1, wait=1.0).received == 1,
    )
    assert server.alive and client.alive
