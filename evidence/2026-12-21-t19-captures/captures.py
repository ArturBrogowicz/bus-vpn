#!/usr/bin/env python3
"""T19: what a capture shows about the VPN (R3, R4, R9, R10). Namespace lab on one VM.

    .venv/bin/python -B evidence/2026-12-21-t19-captures/captures.py [--label NAME]

One run is one cold start of the lab (down, up, check), one server and five captures taken inside
`vl-client`: its WAN side (eth0) and, once the client is connected, tun0. It prints one line per
check, PASS or FAIL, with the numbers behind it and the tshark filter that produced them. The text
that tshark printed is kept in `runs/<label>/raw/`. Exit code 0: every check passed. 1: a check
failed. 2: the run itself broke, so nothing was proven.

  V1  a plain client: on the WAN only ClientHello and ServerHello are readable; TLS 1.3, key
      exchange group 4588, cipher suite; the server name in the ClientHello is readable
  V2  a ping with a marker to the private LAN host: the marker is on tun0 and not on the WAN; the
      same ping after the client has ended is on the WAN (the positive control)
  V3  a client with the debug key log (D18): with the log tshark decrypts the handshake and shows
      CertificateRequest, both Certificates and both CertificateVerify; without it none of them
  V4  a revoked client with the debug key log: the refusal is an alert that only the log reveals
  C   afterwards: key logs deleted, no namespace left, the real system unchanged

The key logs and the throwaway PKI live in a private temporary directory that is deleted at the end.
Captures stay in `runs/<label>/captures/` (git ignores them). `--break NAME` damages the setup on
purpose, to show that the checks can fail (see BREAKS).
"""

from __future__ import annotations

import argparse
import fcntl
import json
import os
import platform
import re
import secrets
import shlex
import shutil
import signal
import ssl
import subprocess
import sys
import tempfile
import time
import zlib
from dataclasses import dataclass, field
from datetime import datetime
from pathlib import Path
from types import FrameType

LOCK_WAIT = 120.0  # seconds that a run waits for the lock of the lab (lab/.lock)
# The first of these signals ends the run through its `finally`; from then on all are ignored.
SIGNALS = (signal.SIGINT, signal.SIGTERM, signal.SIGHUP)
HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
sys.path.insert(0, str(ROOT / "tests"))

import pytest  # noqa: E402  (the harness reports its failures through pytest.fail)
from conftest import Pki  # noqa: E402
from integration.harness import (  # noqa: E402
    CLIENT_WAN,
    LAN_HOST,
    LOCK_FILE,
    PORT,
    SERVER_WAN,
    Lab,
    Program,
    remove_lab,
    sudo_lab,
)
from integration.tools import Pcap, PingResult, parse_ping, ping_command  # noqa: E402
from integration.wire import PRIVATE  # noqa: E402

MARKER = "BUSVPN-MARKER-01"  # 16 bytes, the most that `ping -p` takes
MARKER_FILTER = f'frame contains "{MARKER}"'
PINGS = 10
# One echo packet is 84 bytes, the frame header 3, and TLS adds 22 (header, content type, tag).
BYTES_PER_PING = 84 + 3
CLIENT_NAME = "client1"
REVOKED_NAME = "client2"
# What the server must choose (D15, D16). --break expect-x25519 changes it to 29.
GROUPS = {4588: "X25519MLKEM768", 29: "x25519"}
SUITES = {"0x1301", "0x1302", "0x1303"}  # the three suites of TLS 1.3 (RFC 8446)
HANDSHAKE = {
    1: "ClientHello",
    2: "ServerHello",
    4: "NewSessionTicket",
    8: "EncryptedExtensions",
    11: "Certificate",
    12: "ServerKeyExchange",  # TLS 1.2 only
    13: "CertificateRequest",
    14: "ServerHelloDone",  # TLS 1.2 only
    15: "CertificateVerify",
    16: "ClientKeyExchange",  # TLS 1.2 only
    20: "Finished",
    25: "CompressedCertificate",
}
ALERTS = {0: "close_notify", 42: "bad_certificate", 44: "certificate_revoked", 48: "unknown_ca"}

# `--break`: each damages one thing, and the checks named here have to turn FAIL.
BREAKS = {
    "tun-on-eth0": "the capture 'inside the tunnel' is taken on eth0 instead of tun0 (V2.1)",
    "ping-around-tunnel": "the marker ping is bound to eth0 and bypasses the tunnel (V2.1, V2.2)",
    "control-in-tunnel": "the control ping is sent while the tunnel is still up (V2.3)",
    "ipv6-leak": "an IPv6 UDP packet leaves through eth0 next to the tunnel (V2.2)",
    "no-key-log": "the clients run without --keylog (V3.1 to V3.4, V4.2)",
    "expect-x25519": "the expected key exchange group is 29, x25519 (V1.3)",
    "tls12-server": "the server is `openssl s_server -tls1_2`: its handshake is readable (V1)",
}


# ---- the report and tshark -----------------------------------------------------------------------


@dataclass
class Report:
    out: Path
    results: list[tuple[str, bool]] = field(default_factory=list)
    hows: dict[str, str] = field(default_factory=dict)

    def __post_init__(self) -> None:
        self._file = (self.out / "verdicts.txt").open("w")

    def say(self, text: str = "") -> None:
        print(text, flush=True)
        self._file.write(text + "\n")
        self._file.flush()

    def verdict(self, ident: str, ok: bool, text: str, *how: str) -> None:
        """One check. `how` names the tshark calls (Shark.rows) that the numbers come from."""
        self.results.append((ident, ok))
        self.say(f"{'PASS' if ok else 'FAIL'}  {ident:<5} {text}")
        for name in how:
            self.say(f"            {self.hows[name]}")

    def close(self) -> None:
        self._file.close()


class Shark:
    """tshark on the finished captures. Every call is kept in raw/<name>.txt with its command."""

    def __init__(self, report: Report, raw: Path) -> None:
        self.report = report
        self.raw = raw

    def run(self, pcap: Pcap, name: str, args: list[str], shown: str, keylog: Path | None) -> str:
        decode = ["-n", "-d", f"tcp.port=={PORT},tls"]
        command = ["tshark", "-r", str(pcap.path), *decode]
        listed = ["tshark", "-r", f"captures/{pcap.path.name}", *decode]
        if keylog is not None:
            command += ["-o", f"tls.keylog_file:{keylog}"]
            listed += ["-o", "tls.keylog_file:keys.log"]  # the real path would be of no use
        done = subprocess.run(
            [*command, *args], capture_output=True, text=True, timeout=60, stdin=subprocess.DEVNULL
        )
        if done.returncode != 0:
            raise RuntimeError(f"tshark failed ({done.returncode}) for {name}: {done.stderr}")
        header = f"$ {shlex.join([*listed, *args])}\n"
        (self.raw / f"{name}.txt").write_text(header + (done.stdout or "(no output)\n"))
        self.report.hows[name] = f"{shown}   [{pcap.path.name} -> raw/{name}.txt]"
        return done.stdout

    def rows(
        self, pcap: Pcap, name: str, display_filter: str, *fields: str, keylog: Path | None = None
    ) -> list[list[str]]:
        """One row per frame that matches; several values of one field are joined by commas."""
        args = ["-Y", display_filter, "-T", "fields", "-E", "separator=/t", "-E", "occurrence=a"]
        for one in fields:
            args += ["-e", one]
        shown = f"tshark -Y {shlex.quote(display_filter)} " + " ".join(f"-e {f}" for f in fields)
        return [line.split("\t") for line in self.run(pcap, name, args, shown, keylog).splitlines()]

    def count(self, pcap: Pcap, name: str, display_filter: str) -> int:
        return len(self.rows(pcap, name, display_filter, "frame.number"))

    def verbose(self, pcap: Pcap, name: str, display_filter: str) -> str:
        """The full dissection (-V) of the matching frames: only for plaintext frames."""
        shown = f"tshark -Y {shlex.quote(display_filter)} -V"
        return self.run(pcap, name, ["-Y", display_filter, "-V"], shown, None)


@dataclass
class Env:
    lab: Lab
    pki: Pki
    shark: Shark
    report: Report
    private: Path  # mode 0700: the PKI of this run and the key logs
    captures: Path
    broken: str | None
    expected_group: int
    keylogs: list[Path] = field(default_factory=list)

    def keep(self, pcap: Pcap, name: str) -> Pcap:
        """Move a finished capture to captures/ under a name that says what it is."""
        target = self.captures / f"{name}.pcap"
        shutil.move(pcap.path, target)
        return Pcap(target, PORT)

    def new_keylog(self, name: str) -> Path:
        """An empty key log that only we can read. The client, which is root, appends to it."""
        path = self.private / f"keylog-{name}.txt"
        os.close(os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600))
        self.keylogs.append(path)
        return path

    def client_args(self, keylog: Path) -> list[str]:
        return [] if self.broken == "no-key-log" else ["--keylog", str(keylog)]


# ---- helpers -------------------------------------------------------------------------------------


def handshake_messages(rows: list[list[str]]) -> list[tuple[str, int]]:
    """(sender, type) of every handshake message in rows of (ip.src, types), in capture order."""
    return [(src, int(kind)) for src, kinds, *_ in rows for kind in kinds.split(",")]


def who(address: str) -> str:
    return {CLIENT_WAN: "client", SERVER_WAN: "server"}.get(address, address)


def name_of(kind: int) -> str:
    return f"{HANDSHAKE.get(kind, 'type')}({kind})"


def ping(lab: Lab, destination: str, interface: str | None = None) -> PingResult:
    """PINGS echo requests with the marker as payload, from the client. `interface` binds the
    socket to a device, so that the packets leave through it whatever the routes say."""
    command = ping_command(destination, PINGS, 56, 0.2, 1.0, MARKER.encode().hex())
    if interface:
        command[1:1] = ["-I", interface]
    done = lab.run("client", *command, timeout=PINGS * 0.2 + 16, check=False)
    return parse_ping(done.stdout, f"ping in client ({done.returncode}): {done.stderr}")


def device_for(lab: Lab, destination: str) -> str:
    shown = json.loads(lab.run("client", "ip", "-j", "route", "get", destination).stdout)
    return str(shown[0]["dev"])


def end_client(client: Program) -> None:
    """Ctrl+C of the client. From then on the packets for the LAN follow the default route (F1)."""
    code = client.stop()
    if code != 0:
        raise RuntimeError(client.failure_text(f"the client ended with {code}, not 0"))


def keylog_lines(path: Path) -> int:
    """How many lines the key log has. Only the number is ever shown, never a line."""
    with path.open("rb") as handle:
        return sum(1 for _ in handle)


def x509(source: list[str], data: bytes | None = None) -> tuple[str, str, str]:
    """(subject, issuer, sha256 fingerprint) of the first certificate in a file or of a DER blob,
    as the openssl program prints them. Certificates are public data."""
    command = ["openssl", "x509", "-noout", "-subject", "-issuer", "-nameopt", "RFC2253"]
    command += ["-fingerprint", "-sha256", *source]
    done = subprocess.run(command, input=data, capture_output=True, check=True, timeout=10)
    text = done.stdout.decode()
    found = [re.search(rf"^{key}=(.*)$", text, re.MULTILINE) for key in ("subject", "issuer")]
    found.append(re.search(r"Fingerprint=(\S+)", text))
    if not all(found):
        raise RuntimeError(f"openssl x509 printed an unexpected text: {text!r}")
    subject, issuer, fingerprint = (match[1] for match in found if match)
    return subject, issuer, fingerprint


def cn(name: str) -> str:
    match = re.search(r"CN=([^,]+)", name)
    return match[1] if match else name


def certificate_list(body: bytes) -> list[bytes]:
    """The DER certificates in the body of a TLS 1.3 Certificate message (RFC 8446, 4.4.2)."""
    pos = 1 + body[0]  # certificate_request_context
    end = pos + 3 + int.from_bytes(body[pos : pos + 3])
    pos += 3
    certificates = []
    while pos < end:
        size = int.from_bytes(body[pos : pos + 3])
        certificates.append(body[pos + 3 : pos + 3 + size])
        pos += 3 + size
        pos += 2 + int.from_bytes(body[pos : pos + 2])  # the extensions of this entry
    return certificates


def certificates_sent(
    env: Env, pcap: Pcap, keylog: Path, sender: str, tag: str
) -> tuple[int, list[bytes]] | str:
    """(message type, DER certificates) that `sender` sent, or why there are none. A Certificate
    (11) is read as it is. A CompressedCertificate (25, RFC 8879) is unpacked here, because
    tshark 4.4 shows only its compressed bytes."""
    plain = env.shark.rows(
        pcap,
        f"{tag}-certificate",
        f"tls.handshake.type==11 && ip.src=={sender}",
        "tls.handshake.certificate",
        keylog=keylog,
    )
    if plain:
        return 11, [bytes.fromhex(item) for item in plain[0][0].split(",")]
    packed = env.shark.rows(
        pcap,
        f"{tag}-compressed",
        f"tls.handshake.type==25 && ip.src=={sender}",
        "tls.compress_certificate.algorithm",
        "tls.compress_certificate.uncompressed_length",
        "tls.compress_certificate.compressed_certificate_message",
        keylog=keylog,
    )
    if not packed:
        return f"no Certificate (11) and no CompressedCertificate (25) from the {who(sender)}"
    algorithm, length, data = packed[0]
    if algorithm != "1":  # 1 is zlib; brotli and zstd are not in the standard library
        return f"CompressedCertificate with algorithm {algorithm}; only zlib (1) can be unpacked"
    unpacker = zlib.decompressobj()
    body = unpacker.decompress(bytes.fromhex(data), int(length) + 1)  # bounded: foreign data
    if len(body) != int(length) or not unpacker.eof:
        return f"CompressedCertificate does not unpack to the announced {length} bytes"
    return 25, certificate_list(body)


# ---- V1 and V2: a plain client -------------------------------------------------------------------


def check_handshake(env: Env, pcap: Pcap, client_log: str) -> None:
    shark, report = env.shark, env.report
    hellos = "tls.handshake.type==1 || tls.handshake.type==2"

    seen = handshake_messages(
        shark.rows(pcap, "v1-handshake", "tls.handshake", "ip.src", "tls.handshake.type")
    )
    text = ", ".join(f"{name_of(kind)} from the {who(src)}" for src, kind in seen) or "nothing"
    report.verdict(
        "V1.1",
        seen == [(CLIENT_WAN, 1), (SERVER_WAN, 2)],
        f"handshake messages readable on the WAN: {text} (expected exactly these two)",
        "v1-handshake",
    )

    versions = dict(
        shark.rows(
            pcap, "v1-versions", hellos, "ip.src", "tls.handshake.extensions.supported_version"
        )
    )
    offered, chosen = versions.get(CLIENT_WAN), versions.get(SERVER_WAN)
    report.verdict(
        "V1.2",
        offered == "0x0304" and chosen == "0x0304",
        f"TLS version (supported_versions): the ClientHello offers {offered or 'none'} and "
        f"the ServerHello chose {chosen or 'none'}; expected 0x0304 (TLS 1.3) and nothing else",
        "v1-versions",
    )

    shares = dict(
        shark.rows(pcap, "v1-group", hellos, "ip.src", "tls.handshake.extensions_key_share_group")
    )
    verbose = shark.verbose(pcap, "v1-serverhello-verbose", "tls.handshake.type==2")
    group = shares.get(SERVER_WAN, "")
    named = re.search(rf"Group: (\S+) \({re.escape(group)}\)", verbose)
    report.verdict(
        "V1.3",
        group == str(env.expected_group),
        f"key exchange group of the ServerHello: {group} = {named[1] if named else '?'} (tshark's "
        f"name), expected {env.expected_group} = {GROUPS[env.expected_group]}; the ClientHello "
        f"offered key shares for {shares.get(CLIENT_WAN)}",
        "v1-group",
        "v1-serverhello-verbose",
    )

    suite = shark.rows(pcap, "v1-suite", "tls.handshake.type==2", "tls.handshake.ciphersuite")
    code = suite[0][0] if suite else ""
    suite_name = re.search(rf"Cipher Suite: (\w+) \({re.escape(code)}\)", verbose)
    own = re.search(r"TLSv1\.3 (TLS_\w+)\)", client_log)
    report.verdict(
        "V1.4",
        code in SUITES and suite_name is not None and own is not None and own[1] == suite_name[1],
        f"cipher suite of the ServerHello: {code} = {suite_name[1] if suite_name else '?'}; the "
        f"log of the client says {own[1] if own else 'nothing'}",
        "v1-suite",
        "v1-serverhello-verbose",
    )

    sni = shark.rows(
        pcap, "v1-sni", "tls.handshake.type==1", "tls.handshake.extensions_server_name"
    )
    name = sni[0][0] if sni else ""
    seen = name == "vpn.bus.lab"
    state = "CONFIRMED (PASS: the weakness is there, as documented)" if seen else "NOT found"
    report.verdict(
        "V1.5",
        seen,
        f"limitation {state}: the server name '{name}' is in the ClientHello in plaintext (SNI), "
        "so anybody on the WAN sees which name the client connects to",
        "v1-sni",
    )


@dataclass
class Measured:
    """What the plain scenario measured outside the captures."""

    tun_ping: PingResult
    control_ping: PingResult
    device_in: str  # the device of the route to the LAN host while the client runs
    device_out: str  # and after it has ended
    tx: int  # packets that tun0 sent and received during the ping
    rx: int
    start: float  # when the ping began (seconds since the epoch)


def check_marker(env: Env, wan: Pcap, tun: Pcap, control: Pcap, m: Measured) -> None:
    shark, report = env.shark, env.report

    inside = shark.count(tun, "v2-tun-marker", MARKER_FILTER)
    report.verdict(
        "V2.1",
        inside == 2 * PINGS and m.tun_ping.received == PINGS and m.device_in == "tun0",
        f"marker on tun0: {inside} frames (expected {2 * PINGS}: {PINGS} requests and {PINGS} "
        f"replies); {m.tun_ping.received}/{PINGS} pings answered; tun0 counted {m.tx} packets "
        f"sent and {m.rx} received; the route to {LAN_HOST} leads through {m.device_in}",
        "v2-tun-marker",
    )

    on_wan = shark.count(wan, "v2-wan-marker", MARKER_FILTER)
    private = shark.count(wan, "v2-wan-private", PRIVATE)
    other_ip = shark.count(wan, "v2-wan-other-ip", f"ip && !(tcp.port=={PORT})")
    # `ip` is IPv4 only. IPv6 on the WAN must be nothing but the lab's own link-local housekeeping.
    other_ipv6 = shark.count(wan, "v2-wan-other-ipv6", "ipv6 && !icmpv6")
    housekeeping = [row[0] for row in shark.rows(wan, "v2-wan-icmpv6", "icmpv6", "icmpv6.type")]
    kinds = {"133": "router solicitation", "135": "neighbour solicitation", "143": "MLDv2 report"}
    icmpv6 = ", ".join(
        f"{housekeeping.count(code)} x {code} {kinds.get(code, 'other')}"
        for code in sorted(set(housekeeping))
    )
    data = {
        who(ip): sum(
            int(length)
            for (length,) in shark.rows(
                wan,
                f"v2-wan-data-{who(ip)}",
                f"ip.src=={ip} && tcp.len>0 && frame.time_epoch>={m.start:.6f}",
                "tcp.len",
            )
        )
        for ip in (CLIENT_WAN, SERVER_WAN)
    }
    need = PINGS * BYTES_PER_PING
    report.verdict(
        "V2.2",
        on_wan == 0
        and private == 0
        and other_ip == 0
        and other_ipv6 == 0
        and min(data.values()) >= need,
        f"marker on the WAN (client eth0) while the tunnel is up: {on_wan} frames; frames with a "
        f"10.10.x.x address: {private}; IPv4 frames that are not TCP port {PORT}: {other_ip}; "
        f"IPv6 frames that are not ICMPv6: {other_ipv6}; the ICMPv6 frames that there are "
        f"({len(housekeeping)}: {icmpv6 or 'none'}) are the lab's own links announcing themselves, "
        "and the marker filter covers them; from "
        f"the start of the ping the WAN carried {data['client']} bytes of TLS data to the server "
        f"and {data['server']} back ({PINGS} pings need at least {need} each way)",
        "v2-wan-marker",
        "v2-wan-private",
        "v2-wan-other-ip",
        "v2-wan-other-ipv6",
        "v2-wan-icmpv6",
        "v2-wan-data-client",
        "v2-wan-data-server",
    )

    sent = shark.count(control, "v2-control-marker", MARKER_FILTER)
    sent_private = shark.count(control, "v2-control-private", PRIVATE)
    report.verdict(
        "V2.3",
        sent == PINGS
        and sent_private == PINGS
        and m.control_ping.received == 0
        and m.device_out == "eth0",
        f"positive control, the same ping without the tunnel: the route to {LAN_HOST} leads "
        f"through {m.device_out} (expected eth0, the client has ended); marker on the WAN {sent} "
        f"frames (expected {PINGS}, the requests), frames with a 10.10.x.x address {sent_private}; "
        f"{m.control_ping.received}/{PINGS} answered (expected 0: the LAN is unreachable without "
        "the tunnel). The filter of V2.2 finds the marker here, so its zero there means something",
        "v2-control-marker",
        "v2-control-private",
    )


def scenario_plain(env: Env) -> None:
    lab = env.lab
    lab.server()
    lab.gateway()  # forwarding and the firewall: the server is the gateway of the LAN
    wan_capture = lab.capture("client", "eth0")  # before the client: the handshake is in it
    client = lab.client()
    tun_capture = lab.capture("client", "eth0" if env.broken == "tun-on-eth0" else "tun0")
    device_in = device_for(lab, LAN_HOST)
    before = lab.link_stats("client", "tun0")
    start = time.time()
    tun_ping = ping(lab, LAN_HOST, "eth0" if env.broken == "ping-around-tunnel" else None)
    after = lab.link_stats("client", "tun0")
    if env.broken == "ipv6-leak":  # not ICMPv6: what a program that ignores the tunnel would send
        leak = "import socket; s = socket.socket(socket.AF_INET6, socket.SOCK_DGRAM); "
        leak += "s.sendto(b'leak', ('ff02::1', 9, 0, socket.if_nametoindex('eth0')))"
        lab.run("client", "python3", "-c", leak)
    tun_pcap = env.keep(tun_capture.stop(allow_empty=True), "plain-tun0")  # before the client ends
    wan_pcap = env.keep(wan_capture.stop(), "plain-wan")

    def control() -> tuple[Pcap, PingResult, str]:
        capture = lab.capture("client", "eth0")
        device = device_for(lab, LAN_HOST)
        answers = ping(lab, LAN_HOST)
        return env.keep(capture.stop(), "plain-wan-no-vpn"), answers, device

    if env.broken == "control-in-tunnel":
        control_pcap, control_ping, device_out = control()
        end_client(client)
    else:
        end_client(client)
        control_pcap, control_ping, device_out = control()

    check_handshake(env, wan_pcap, client.log)
    measured = Measured(
        tun_ping,
        control_ping,
        device_in,
        device_out,
        after["tx"]["packets"] - before["tx"]["packets"],
        after["rx"]["packets"] - before["rx"]["packets"],
        start,
    )
    check_marker(env, wan_pcap, tun_pcap, control_pcap, measured)
    env.report.say()


def scenario_tls12(env: Env) -> None:
    """--break tls12-server: only V1 is asked. In TLS 1.2 the certificates cross the WAN in
    plaintext, so a check that can fail must say so."""
    lab, pki = env.lab, env.pki
    cert, key = pki.server
    server = ["openssl", "s_server", "-www", "-accept", str(PORT), "-naccept", "1", "-tls1_2"]
    server += ["-cert", str(cert), "-cert_chain", str(cert), "-key", str(key)]
    server += ["-Verify", "1", "-CAfile", str(pki.ca)]
    lab.start("server", "openssl s_server", server, ready=r"ACCEPT")
    capture = lab.capture("client", "eth0")
    client_cert, client_key = pki.client(CLIENT_NAME)
    client = ["openssl", "s_client", "-connect", f"{SERVER_WAN}:{PORT}", "-tls1_2"]
    client += ["-servername", "vpn.bus.lab", "-CAfile", str(pki.ca)]
    client += ["-cert", str(client_cert), "-cert_chain", str(client_cert), "-key", str(client_key)]
    lab.run("client", *client, check=False)  # it ends when its input (/dev/null) ends
    check_handshake(env, env.keep(capture.stop(), "tls12-wan"), "")
    env.report.say()


# ---- V3 and V4: the key log ----------------------------------------------------------------------


def scenario_mtls(env: Env) -> None:
    """An accepted client with the key log: what tshark shows with and without it."""
    lab, shark, report = env.lab, env.shark, env.report
    keylog = env.new_keylog("accepted")
    wan_capture = lab.capture("client", "eth0")
    end_client(lab.client(args=env.client_args(keylog)))
    pcap = env.keep(wan_capture.stop(), "mtls-wan")
    lines = keylog_lines(keylog)
    advice = f"the key log has {lines} lines" + ("" if lines else ", was --keylog given?")

    types = " || ".join(f"tls.handshake.type=={kind}" for kind in (11, 13, 15, 25))
    hidden = shark.count(pcap, "v3-control", types)
    report.verdict(
        "V3.0",
        hidden == 0,
        f"control, this capture read without the key log: {hidden} frames with Certificate (11), "
        "CertificateRequest (13), CertificateVerify (15) or CompressedCertificate (25)",
        "v3-control",
    )

    every = shark.rows(
        pcap, "v3-handshake", "tls.handshake", "ip.src", "tls.handshake.type", keylog=keylog
    )
    sequence = " ".join(f"{who(src)[0]}>{name_of(kind)}" for src, kind in handshake_messages(every))
    report.say(f"            with the key log the handshake reads: {sequence}")

    request = shark.rows(
        pcap,
        "v3-certificaterequest",
        "tls.handshake.type==13",
        "ip.src",
        "tls.compress_certificate.algorithm",
        keylog=keylog,
    )
    compression = request[0][1] if request else ""
    report.verdict(
        "V3.1",
        len(request) == 1 and request[0][0] == SERVER_WAN,
        f"CertificateRequest (13) from the server: {len(request)} message(s)"
        + (
            ", the server asks the client for a certificate and offers certificate compression "
            f"with algorithms {compression} (1 is zlib, 3 is zstd)"
            if len(request) == 1
            else ""
        )
        + f" ({advice})",
        "v3-certificaterequest",
    )

    root_subject = x509(["-in", str(env.pki.ca)])[0]
    for ident, sender, role, file in (
        ("V3.2", SERVER_WAN, "server", env.pki.server[0]),
        ("V3.3", CLIENT_WAN, "client", env.pki.client(CLIENT_NAME)[0]),
    ):
        sent = certificates_sent(env, pcap, keylog, sender, f"v3-{role}")
        if isinstance(sent, str):
            report.verdict(
                ident,
                False,
                f"certificate of the {role}: {sent} ({advice})",
                f"v3-{role}-certificate",
            )
            continue
        kind, blobs = sent
        chain = [x509(["-inform", "DER"], blob) for blob in blobs]
        file_subject, _, file_fingerprint = x509(["-in", str(file)])
        steps = " <- ".join(
            f"{cn(subject)} (issued by {cn(issuer)})" for subject, issuer, _ in chain
        )
        report.verdict(
            ident,
            chain[0][0] == file_subject
            and chain[0][2] == file_fingerprint
            and chain[-1][1] == root_subject
            and all(subject != issuer for subject, issuer, _ in chain),
            f"certificate of the {role}: {name_of(kind)} from the {role}"
            + (", compressed with zlib (RFC 8879) and unpacked here" if kind == 25 else "")
            + f"; chain of {len(chain)}: {steps}; no self-signed root is sent; the leaf has the "
            f"sha256 fingerprint {chain[0][2][:23]}... of {file.name}",
            f"v3-{role}-certificate" if kind == 11 else f"v3-{role}-compressed",
        )

    verify = shark.rows(
        pcap, "v3-certificateverify", "tls.handshake.type==15", "ip.src", keylog=keylog
    )
    senders = sorted(who(src) for src, *_ in verify)
    report.verdict(
        "V3.4",
        senders == ["client", "server"],
        f"CertificateVerify (15) from: {', '.join(senders) or 'nobody'}; each side proves that it "
        f"holds the key of its certificate ({advice})",
        "v3-certificateverify",
    )

    refused = shark.count(pcap, "v4-control", "tls.alert_message.desc==44")
    report.verdict(
        "V4.0",
        refused == 0,
        f"control for V4.2, the accepted client read with the key log: {refused} alerts "
        "'certificate revoked' (44)",
        "v4-control",
    )
    report.say()


def scenario_revoked(env: Env) -> None:
    lab, shark, report = env.lab, env.shark, env.report
    env.pki.run(
        "revoke.sh", REVOKED_NAME
    )  # the running server reads the CRL at the next login (D14)
    keylog = env.new_keylog("revoked")
    wan_capture = lab.capture("client", "eth0")
    client = lab.client(env.pki.client(REVOKED_NAME), wait=False, args=env.client_args(keylog))
    code = client.wait_exit(timeout=20)
    pcap = env.keep(wan_capture.stop(), "revoked-wan")
    lines = keylog_lines(keylog)
    server = next(program for program in lab.programs if program.name == "busvpn server")
    by_client = re.search(r"busvpn: error: (.*)", client.log)
    by_server = re.search(r"WARNING (connection from \S+ closed: .*revoked.*)", server.log)

    hidden = shark.count(pcap, "v4-alert-without-key-log", "tls.alert_message")
    data = shark.rows(
        pcap,
        "v4-last-data",
        f"ip.src=={SERVER_WAN} && tcp.len>0 && tls.app_data",
        "frame.number",
        "tcp.len",
    )
    last = f"frame {data[-1][0]} with {data[-1][1]} bytes" if data else "none"
    report.verdict(
        "V4.1",
        hidden == 0 and code == 4 and bool(data),
        f"revoked client, read without the key log: {hidden} frames with an alert, the refusal is "
        f"invisible: the last segment with data from the server ({last}) is TLS application "
        f"data; the client ended with exit code {code}",
        "v4-alert-without-key-log",
        "v4-last-data",
    )

    alert = shark.rows(
        pcap,
        "v4-alert-with-key-log",
        "tls.alert_message.desc==44",
        "frame.number",
        "ip.src",
        "tls.alert_message.level",
        "tls.alert_message.desc",
        keylog=keylog,
    )
    if alert:
        frame, source, level, description = alert[0]
        shown = (
            f"frame {frame} from the {who(source)}, level {level} (2 is fatal), description "
            f"{description} = {ALERTS.get(int(description), '?')}"
        )
    else:
        shown = f"no alert 44 (the key log has {lines} lines)"
    report.verdict(
        "V4.2",
        len(alert) == 1 and alert[0][1] == SERVER_WAN and alert[0][3] == "44",
        f"revoked client, read with the key log: {shown}",
        "v4-alert-with-key-log",
    )

    report.verdict(
        "V4.3",
        bool(by_client and by_server and "revoked" in by_client[1]),
        f"both programs name the same reason. Client: '{by_client[1] if by_client else '?'}' "
        f"Server: '{by_server[1] if by_server else '?'}'",
    )
    report.say()


# ---- the run -------------------------------------------------------------------------------------


def git(*args: str) -> str:
    done = subprocess.run(["git", "-C", str(ROOT), *args], capture_output=True, text=True)
    return done.stdout


def first_line(*command: str) -> str:
    done = subprocess.run(command, capture_output=True, text=True, timeout=10)
    return (done.stdout or done.stderr).splitlines()[0].strip().rstrip(".")


def header(report: Report, broken: str | None) -> None:
    status = git(
        "status",
        "--porcelain",
        "--",
        "src",
        "deploy",
        "lab",
        "scripts",
        "config",
        "tests/integration",
    )
    changed = [line[3:] for line in status.splitlines()]
    tree = "UNCOMMITTED changes in " + ", ".join(changed) if changed else "tree clean"
    commit = git("rev-parse", "--short", "HEAD").strip()
    now = datetime.now().astimezone().isoformat(timespec="seconds")
    report.say("T19 captures. Namespace lab on one VM (not the two-machine evidence of T23)")
    report.say(f"date    {now}")
    report.say(f"commit  {commit}, {tree}")
    report.say(
        f"tools   {first_line('tshark', '--version')}; {first_line('tcpdump', '--version')}; "
        f"{ssl.OPENSSL_VERSION}; Python {platform.python_version()}; kernel {platform.release()}"
    )
    if broken:
        report.say(f"DAMAGED ON PURPOSE (--break {broken}): {BREAKS[broken]}")
    report.say()


def real_system() -> dict[str, str]:
    """What the lab must never change: links, IPv4 routes and forwarding of the VM itself."""

    def out(*command: str) -> str:
        return subprocess.run(command, capture_output=True, text=True, timeout=10).stdout

    return {
        "ip -br link": out("ip", "-br", "link"),
        "ip route": out("ip", "route"),
        "ip_forward": Path("/proc/sys/net/ipv4/ip_forward").read_text(),
    }


def make_pki(private: Path) -> Pki:
    """A throwaway PKI made by the project's script. The root passphrase is random, never shown."""
    passphrase = private / "root-ca.pass"
    passphrase.write_text(secrets.token_urlsafe(24) + "\n")
    passphrase.chmod(0o600)
    # Trust files that the group can write are refused (F13), and the umask of this VM is 0002.
    old = os.umask(0o022)
    try:
        command = [str(ROOT / "scripts" / "pki" / "create.sh"), str(private / "pki")]
        command += ["--root-pass-file", str(passphrase)]
        done = subprocess.run(
            command, capture_output=True, text=True, timeout=120, stdin=subprocess.DEVNULL
        )
    finally:
        os.umask(old)
    if done.returncode != 0:
        raise RuntimeError(f"create.sh failed ({done.returncode}): {done.stderr}")
    return Pki(private / "pki", passphrase)


def take_lock() -> int:
    """The lock that the integration tests take too: names and addresses of the lab are global."""
    fd = os.open(LOCK_FILE, os.O_RDONLY | os.O_CREAT, 0o644)
    deadline = time.monotonic() + LOCK_WAIT
    while True:
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            return fd
        except BlockingIOError:
            if time.monotonic() > deadline:
                os.close(fd)
                raise RuntimeError(
                    f"another run has held {LOCK_FILE} for {LOCK_WAIT:g} s"
                ) from None
            time.sleep(0.5)


def interrupt(signum: int, frame: FrameType | None) -> None:
    """The first signal ends the run through its `finally`. From then on all three are ignored: a
    second one (Ctrl+C twice, `timeout` after `kill`) must not stop the cleanup half way and leave
    the lab, the PKI and the key logs behind."""
    for number in SIGNALS:
        signal.signal(number, signal.SIG_IGN)
    raise KeyboardInterrupt


def main() -> int:
    parser = argparse.ArgumentParser(
        description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter
    )
    parser.add_argument(
        "--label",
        default=datetime.now().strftime("%Y%m%d-%H%M%S"),
        help="the run is kept in runs/LABEL (default: the time)",
    )
    parser.add_argument("--out", type=Path, help="keep the run here instead of runs/LABEL")
    parser.add_argument(
        "--break",
        dest="broken",
        choices=sorted(BREAKS),
        metavar="NAME",
        help="damage the setup on purpose, one of: " + "; ".join(BREAKS),
    )
    args = parser.parse_args()

    out = (args.out or HERE / "runs" / args.label).resolve()
    if out.exists() and any(out.iterdir()):
        print(f"{out} exists and is not empty; choose another --label", file=sys.stderr)
        return 2
    for sub in ("raw", "captures", "lab"):
        (out / sub).mkdir(parents=True, exist_ok=True)
    report = Report(out)
    for number in SIGNALS:  # before anything that has to be cleaned up exists
        signal.signal(number, interrupt)
    private = Path(tempfile.mkdtemp(prefix="t19-"))  # mode 0700
    lock = -1
    locked = False
    env: Env | None = None
    broke = False
    before = real_system()
    started = time.monotonic()
    try:
        lock = take_lock()
        locked = True  # from here on the lab is ours, and only then may this run remove it
        header(report, args.broken)
        # A run that was killed (SIGKILL) cannot clean up. Its key log would still be in there.
        stale = sorted(set(Path(tempfile.gettempdir()).glob("t19-*")) - {private})
        if stale:
            report.say(
                f"WARNING  left by a killed run, delete them (they may hold a key log): {stale}"
            )
        remove_lab()  # a cold start: whatever an earlier run left is gone
        pki = make_pki(private)
        group = 29 if args.broken == "expect-x25519" else 4588
        env = Env(
            Lab(out / "lab", pki),
            pki,
            Shark(report, out / "raw"),
            report,
            private,
            out / "captures",
            args.broken,
            group,
        )
        for command in ("up", "check"):
            done = subprocess.run(
                sudo_lab(command),
                capture_output=True,
                text=True,
                timeout=60,
                stdin=subprocess.DEVNULL,
            )
            if done.returncode != 0:
                raise RuntimeError(f"lab {command} failed ({done.returncode}): {done.stderr}")
        report.verdict("L1", True, f"cold start; netns-lab.sh check says '{done.stdout.strip()}'")
        report.say()
        if args.broken == "tls12-server":
            scenario_tls12(env)
        else:
            scenario_plain(env)
            scenario_mtls(env)
            scenario_revoked(env)
    except (Exception, pytest.fail.Exception, KeyboardInterrupt) as exc:
        broke = True
        report.say(f"ERROR  the run broke, what follows is not proven: {type(exc).__name__}: {exc}")
    finally:
        # Without the lock the lab belongs to another run, and removing it would destroy that run.
        try:
            if env:
                env.lab.teardown()
            if locked:
                remove_lab()
        except (Exception, pytest.fail.Exception) as exc:
            broke = True
            report.say(f"ERROR  the lab could not be removed: {exc}")
        shutil.rmtree(private, ignore_errors=True)
        if lock >= 0:
            os.close(lock)

    # Nothing may be left behind: the key logs, the namespaces, a change of the real system.
    made = env.keylogs if env else []
    left = [path.name for path in made if path.exists()] + [private.name] * private.exists()
    report.verdict(
        "C1",
        not left,
        f"key logs and PKI deleted ({len(made)} key logs were made)"
        if not left
        else f"LEFT BEHIND: {left}",
    )
    netns = subprocess.run(["ip", "netns", "list"], capture_output=True, text=True).stdout.strip()
    if locked:
        report.verdict(
            "C2",
            not netns,
            "no namespace left (ip netns list is empty)"
            if not netns
            else f"namespaces left: {netns}",
        )
    else:
        report.say("NOTE  C2  not checked: this run never held the lock and did not touch the lab")
    after = real_system()
    changed = [key for key in before if before[key] != after[key]]
    report.verdict(
        "C3",
        not changed,
        "the real system is unchanged (ip -br link, ip route, ip_forward)"
        if not changed
        else f"the real system changed: {changed}",
    )

    bad = [ident for ident, ok in report.results if not ok]
    seconds = time.monotonic() - started
    report.say()
    if broke:
        report.say(f"RESULT: ERROR after {seconds:.0f} s: the run broke ({len(bad)} checks failed)")
    elif bad:
        report.say(
            f"RESULT: FAIL, {len(bad)} of {len(report.results)} checks failed: "
            f"{', '.join(bad)} ({seconds:.0f} s)"
        )
    else:
        n = len(report.results)
        report.say(f"RESULT: PASS, {n} of {n} checks ({seconds:.0f} s)")
    report.say(f"kept in {out}")
    report.close()
    return 2 if broke else 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
