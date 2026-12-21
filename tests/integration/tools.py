"""The tools that the tests use inside the lab, and how to read what they print.

Nothing here knows about the lab's mechanics: `Capture` and `LinkWatch` get the `Lab` they run
in, everything else works on text or files.
"""

from __future__ import annotations

import json
import re
import signal
import socket
import struct
import subprocess
from collections.abc import Mapping
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path
from typing import TYPE_CHECKING, Any

import pytest

from busvpn.framing import FrameType, encode

if TYPE_CHECKING:
    from .harness import Lab, Program


# ---- what busvpn prints at the end of a session ---------------------------------------------


@dataclass(frozen=True)
class Traffic:
    """What a program counted for one direction of its session: IPv4 packets and their bytes."""

    packets: int
    bytes: int
    dropped: Mapping[str, int]  # reason -> number, for example {"not IPv4": 2}

    @property
    def seen(self) -> int:
        """Every packet that reached the rules: passed or dropped."""
        return self.packets + sum(self.dropped.values())


_COUNTS = r"(\d+) packets?, (\d+) bytes, dropped: ([^;\n]*)"
_SUMMARY = re.compile(rf"(?:to|from) \w+: {_COUNTS}; (?:to|from) \w+: {_COUNTS}")


def session_counters(program: Program) -> tuple[Traffic, Traffic]:
    """(outbound, inbound) from the summary that a program logs when its session ends.

    The one place that knows the format: "to server: 3 packets, 252 bytes, dropped: none;
    from server: ...". The client's session ends when it stops, the server's when its client
    has gone. When T16 changes the summary, change this function and nothing else.
    """
    matches = _SUMMARY.findall(program.log)
    if not matches:
        pytest.fail(program.failure_text(f"no session summary in the log of {program.name}"))
    *outbound, inbound_packets, inbound_bytes, inbound_dropped = matches[-1]
    return (
        Traffic(int(outbound[0]), int(outbound[1]), _dropped(outbound[2])),
        Traffic(int(inbound_packets), int(inbound_bytes), _dropped(inbound_dropped)),
    )


def thrown_away(program: Program) -> int:
    """How many packets the server read from tun0 and threw away while nobody was connected, by its
    log lines "N packets were thrown away while no client was connected". The kernel counts them
    as read, the session counters do not."""
    return sum(int(n) for n in re.findall(r"(\d+) packets were thrown away", program.log))


def _dropped(text: str) -> dict[str, int]:
    if text.strip() == "none":
        return {}
    pairs = (item.rsplit(": ", 1) for item in text.split(", "))
    return {reason: int(count) for reason, count in pairs}


# ---- when something was logged ------------------------------------------------------------------

_STAMP = r"^(\d{4}-\d\d-\d\d \d\d:\d\d:\d\d),(\d{3}) "


def logged_at(program: Program, pattern: str) -> float:
    """When the first line of the log that matches `pattern` was written, in seconds since the
    epoch, by the time stamp that the program put on it (milliseconds). Polling a log with
    wait_for() is only as exact as the polling; this is for a time that is part of the claim, such
    as "both sides noticed the cut within 20 s"."""
    match = re.search(_STAMP + rf".*(?:{pattern})", program.log, re.MULTILINE)
    if match is None:
        pytest.fail(program.failure_text(f"no line matches {pattern!r}"), pytrace=False)
    return datetime.strptime(match[1], "%Y-%m-%d %H:%M:%S").timestamp() + int(match[2]) / 1000


# ---- what a client says when the tunnel is gone (D35) -------------------------------------------

# Word for word what the user reads at the end of a client that has been connected, whatever
# ended it (the same sentence as in routes.RouteWatch.poll).
TUNNEL_GONE = (
    r"The VPN has stopped: traffic for 10\.10\.10\.0/24, 10\.10\.20\.0/24 is not protected now"
)


def assert_the_tunnel_is_gone(client: Program, level: str) -> None:
    """The log of a client that has ended after a session has the sentence once, at `level`: INFO
    when the user's signal ended it (the sentence is then the last line), ERROR for any end that
    nobody asked for (then the line after it is the reason, which `busvpn: error:` prints)."""
    lines = client.log.strip().splitlines()
    found = [
        n for n, line in enumerate(lines) if re.search(_STAMP + rf"{level} {TUNNEL_GONE}$", line)
    ]
    said = client.log.count("The VPN has stopped")
    last = len(lines) - 1 if level == "INFO" else len(lines) - 2
    assert said == 1 and found == [last], client.failure_text(
        f"the sentence of D35 is not once at {level} in the place before the end "
        f"(said {said} times, at lines {found})"
    )


# ---- ping ---------------------------------------------------------------------------------------


@dataclass(frozen=True)
class PingResult:
    sent: int
    received: int
    output: str
    reply_times: list[float]  # seconds since the epoch, one per reply (ping -D)

    @property
    def loss(self) -> float:
        return 1 - self.received / self.sent if self.sent else 1.0

    @property
    def longest_gap(self) -> float:
        """The longest time between two replies in a row, in seconds."""
        times = self.reply_times
        return max(
            (later - earlier for earlier, later in zip(times, times[1:], strict=False)), default=0.0
        )


_PING_COUNTS = re.compile(r"(\d+) packets transmitted, (\d+) received")
_PING_REPLY = re.compile(r"^\[(\d+\.\d+)\] \d+ bytes from", re.MULTILINE)


_PING_TIME = re.compile(r"^\[\d+\.\d+\] \d+ bytes from .* time=([\d.]+) ms", re.MULTILINE)


def ping_rtt(result: PingResult) -> tuple[float, float, float]:
    """(smallest, median, largest) round trip of a ping in milliseconds, from the replies. The
    median and not the mean: one reply that a busy machine held up for 130 ms (seen in the lab)
    would move the mean of five by 25 ms."""
    times = sorted(float(milliseconds) for milliseconds in _PING_TIME.findall(result.output))
    if not times:
        pytest.fail(f"no round trip times in the output of ping:\n{result.output}", pytrace=False)
    return times[0], times[len(times) // 2], times[-1]


def ping_command(
    destination: str, count: int, size: int, interval: float, wait: float, pattern: str | None
) -> list[str]:
    command = [
        "ping",
        "-D",
        "-c",
        str(count),
        "-i",
        str(interval),
        "-W",
        f"{wait:g}",
        "-s",
        str(size),
    ]
    return [*command, *(["-p", pattern] if pattern else []), destination]


def parse_ping(output: str, problem: str) -> PingResult:
    counts = _PING_COUNTS.search(output)
    if counts is None:
        pytest.fail(f"{problem}\n{output}", pytrace=False)
    replies = [float(seconds) for seconds in _PING_REPLY.findall(output)]
    return PingResult(int(counts[1]), int(counts[2]), output, replies)


# ---- iperf3 -------------------------------------------------------------------------------------


def parse_iperf3(program: Program) -> dict[str, Any]:
    """The JSON of a finished `iperf3 -J`; fails with the program's output if there is none."""
    program.wait_exit(timeout=60)
    try:
        data: dict[str, Any] = json.loads(program.log)
    except json.JSONDecodeError:
        pytest.fail(program.failure_text("iperf3 printed no JSON"), pytrace=False)
    if "error" in data:
        pytest.fail(program.failure_text(f"iperf3 failed: {data['error']}"), pytrace=False)
    return data


def iperf_intervals(data: dict[str, Any]) -> dict[str, list[int]]:
    """Bytes per reporting interval: "forward" is client to server, "reverse" server to client
    (with -R, or the second stream of --bidir)."""
    result: dict[str, list[int]] = {}
    for interval in data["intervals"]:
        for key, direction in (("sum", "forward"), ("sum_bidir_reverse", "reverse")):
            if key in interval:
                result.setdefault(direction, []).append(interval[key]["bytes"])
    if data["start"]["test_start"]["reverse"]:  # with -R the plain "sum" flows to the client
        result = {"reverse": result["forward"]}
    return result


def iperf_mbit(data: dict[str, Any]) -> dict[str, float]:
    """Received throughput per direction in Mbit/s: a number to look at, never to test."""
    end = data["end"]
    if "sum_received_bidir_reverse" in end:
        return {
            "forward": end["sum_received"]["bits_per_second"] / 1e6,
            "reverse": end["sum_received_bidir_reverse"]["bits_per_second"] / 1e6,
        }
    direction = "reverse" if data["start"]["test_start"]["reverse"] else "forward"
    return {direction: end["sum_received"]["bits_per_second"] / 1e6}


# ---- captures -----------------------------------------------------------------------------------


class Pcap:
    """A finished capture, read with tshark."""

    def __init__(self, path: Path, tls_port: int) -> None:
        self.path = path
        self._tls_port = tls_port

    def rows(self, display_filter: str, *fields: str) -> list[list[str]]:
        """One row per packet that matches; several values of a field are joined by a comma."""
        command = ["tshark", "-r", str(self.path), "-n", "-d", f"tcp.port=={self._tls_port},tls"]
        command += ["-Y", display_filter] if display_filter else []
        command += ["-T", "fields", "-E", "separator=/t", "-E", "occurrence=a"]
        for field in fields:
            command += ["-e", field]
        done = subprocess.run(
            command, capture_output=True, text=True, timeout=60, stdin=subprocess.DEVNULL
        )
        if done.returncode != 0:
            pytest.fail(f"tshark failed on {self.path} ({done.returncode}):\n{done.stderr}")
        return [line.split("\t") for line in done.stdout.splitlines()]

    def count(self, display_filter: str) -> int:
        return len(self.rows(display_filter, "frame.number"))


class Capture:
    """tcpdump on one interface of a node. Start it before what you want to see, then stop()."""

    def __init__(self, lab: Lab, node: str, interface: str, tls_port: int) -> None:
        self.name = f"{node}/{interface}"
        self._tls_port = tls_port
        self._path = lab.tmp / f"{node}-{interface}-{len(lab.programs)}.pcap"
        # tcpdump writes to its standard output, which is a file of ours: the capture is not
        # root-owned, and tcpdump cannot fail by dropping its rights and then writing as nobody.
        # --immediate-mode: into a file, libpcap holds packets back for up to a second, and a
        # capture that is stopped right after the traffic would miss the last ones.
        command = ["tcpdump", "-i", interface, "-n", "-s", "0", "-U", "--immediate-mode", "-w", "-"]
        self._program = lab.start(
            node, f"tcpdump {self.name}", command, ready=r"listening on ", stdout=self._path
        )

    def stop(self, allow_empty: bool = False) -> Pcap:
        """End the capture. One that is empty, or has lost packets, fails the test. allow_empty:
        for a claim that nothing crosses this interface (T19 on tun0 when the tunnel is bypassed),
        where an empty capture is the answer and not a broken run."""
        self._program.stop(signal.SIGINT)
        log = self._program.log
        counts = {}
        for what in ("captured", "received by filter", "dropped by kernel"):
            match = re.search(rf"(\d+) packets {what}", log)
            assert match, f"tcpdump printed no statistics: {log}"
            counts[what] = int(match[1])
        if counts["captured"] == 0 and not allow_empty:
            pytest.fail(f"the capture on {self.name} is empty, it proves nothing", pytrace=False)
        # "received by filter" is what reached tcpdump, "captured" what it has written.
        if counts["dropped by kernel"] or counts["captured"] != counts["received by filter"]:
            pytest.fail(f"tcpdump on {self.name} lost packets: {log}", pytrace=False)
        return Pcap(self._path, self._tls_port)


class LinkWatch:
    """`ip monitor link` in a node: the record of every interface that appears or goes away,
    from the moment the constructor returns. A look at `ip link` cannot show that a device
    never existed; this can."""

    def __init__(self, lab: Lab, node: str) -> None:
        self._program = lab.start(node, f"ip monitor {node}", ["ip", "monitor", "link"])
        # The monitor has no "ready" line. A device that lives for a moment proves that it listens.
        lab.run(node, "ip", "link", "add", "probe0", "type", "veth", "peer", "name", "probe1")
        self._program.wait_for(r"probe0", timeout=5)
        lab.run(node, "ip", "link", "del", "probe0")
        self._program.wait_for(r"Deleted .*probe0", timeout=5)

    @property
    def events(self) -> str:
        return self._program.log

    def mark(self) -> int:
        """A position in the record, for events_since()."""
        return len(self.events)

    def events_since(self, mark: int) -> str:
        return self.events[mark:]


# ---- the firewall of the server ----------------------------------------------------------------


def rule_counters(nft_json: str) -> dict[str, int]:
    """The packets counted by each rule of a table (`nft -j list table`), by the rule's comment."""
    counts: dict[str, int] = {}
    for item in json.loads(nft_json)["nftables"]:
        rule = item.get("rule")
        if rule is None or "comment" not in rule:
            continue
        for expression in rule["expr"]:
            if "counter" in expression:
                counts[rule["comment"]] = expression["counter"]["packets"]
    return counts


# ---- one TCP connection ------------------------------------------------------------------------

# Run by Lab.probe() in a node: host, port, time limit. The difference between "refused" and
# "timeout" is the point: a refusal means that the packets arrived and the port is closed, a
# timeout that something dropped them.
PROBE_SCRIPT = """
import socket, sys
s = socket.socket()
s.settimeout(float(sys.argv[3]))
try:
    s.connect((sys.argv[1], int(sys.argv[2])))
    print("connected")
except ConnectionRefusedError:
    print("refused")
except TimeoutError:
    print("timeout")
except OSError as exc:
    print("error", exc.strerror)
"""


# ---- packets that the real client never sends --------------------------------------------------


def _checksum(data: bytes) -> int:
    """The Internet checksum of RFC 1071, so that the packets are real ones."""
    if len(data) % 2:
        data += b"\0"
    total = sum(struct.unpack(f"!{len(data) // 2}H", data))
    while total > 0xFFFF:
        total = (total & 0xFFFF) + (total >> 16)
    return ~total & 0xFFFF


def echo_request(
    source: str,
    destination: str,
    marker: str,
    *,
    options: bytes = b"",
    total_length: int | None = None,
    padding: int = 0,
) -> bytes:
    """An ICMP echo request in an IPv4 packet with correct checksums. The marker is its payload,
    to find it in a capture. `options` go into the header, `total_length` lies about the size, and
    `padding` is added to the payload (to reach a size)."""
    payload = marker.encode() + bytes(padding)
    icmp = struct.pack("!BBHHH", 8, 0, 0, 0x4242, 1) + payload
    icmp = icmp[:2] + struct.pack("!H", _checksum(icmp)) + icmp[4:]
    header_size = 20 + len(options)
    total = header_size + len(icmp) if total_length is None else total_length
    addresses = socket.inet_aton(source) + socket.inet_aton(destination)
    header = struct.pack("!BBHHHBBH", 0x40 | header_size // 4, 0, total, 0x4242, 0, 64, 1, 0)
    header += addresses + options
    header = header[:10] + struct.pack("!H", _checksum(header)) + header[12:]
    return header + icmp


def ipv6_packet(marker: str) -> bytes:
    """An IPv6 packet (ICMPv6 echo request from fe80::2 to fe80::1). The kernel sends such packets
    into a tun device by itself; D29 drops them."""
    payload = struct.pack("!BBHHH", 128, 0, 0, 1, 1) + marker.encode()
    link_local = [socket.inet_pton(socket.AF_INET6, f"fe80::{n}") for n in (2, 1)]
    return struct.pack("!IHBB", 6 << 28, len(payload), 58, 64) + b"".join(link_local) + payload


def data_frame(packet: bytes) -> bytes:
    return encode(FrameType.DATA, packet)


def raw_frame(kind: int, payload: bytes) -> bytes:
    """A frame as the decoder reads it, whatever the content: encode() refuses the invalid ones."""
    return struct.pack("!BH", kind, len(payload)) + payload


def peer_result(program: Program) -> dict[str, Any]:
    """What peer.py reported at its end ("result: {...}" in its log). It must have ended."""
    program.wait_exit(timeout=30)
    match = re.search(r"^result: (\{.*\})$", program.log, re.MULTILINE)
    if match is None:
        pytest.fail(program.failure_text(f"{program.name} reported no result"), pytrace=False)
    result: dict[str, Any] = json.loads(match[1])
    return result


def read_echo(packet: bytes) -> tuple[str, str, int, str]:
    """(source, destination, ICMP type, marker) of a packet that echo_request() could have made
    (or the reply to it), so that a test can say which of its packets came back."""
    header = (packet[0] & 0x0F) * 4
    source, destination = (socket.inet_ntoa(packet[at : at + 4]) for at in (12, 16))
    return source, destination, packet[header], packet[header + 8 :].rstrip(b"\0").decode()
