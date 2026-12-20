# ruff: noqa: E501  (the edits quote lines of the product and of deploy/server-net.sh verbatim)
"""Deliberate breakages of the product on copies of the project; the new tests must go red.

    .venv/bin/python evidence/2026-12-20-access-tests/breakages.py <scratch-dir> [name ...]

Needs the lab (sudo -n) and about 12 minutes for all of them. Nothing in the project is changed.

For each breakage: a fresh copy of the project (without .venv, .git and pki), one edit, and the
tests that are supposed to notice, run from the copy with PYTHONPATH pointing into the copy.
Writes one log per breakage and a summary table.
"""

import os
import re
import shutil
import subprocess
import sys
import tempfile
import time
from pathlib import Path

PROJECT = Path(__file__).resolve().parents[2]
SCRATCH = Path(sys.argv[1])  # an empty directory of your own: the copies and the logs go there
VENV_PYTHON = PROJECT / ".venv" / "bin" / "python"
OUT = SCRATCH / "breaks-out"
OUT.mkdir(exist_ok=True)

LINE_NO_FINAL_DROP = '\t\tcounter drop comment "everything else that would be forwarded"\n'
LINE_NO_TUNNEL_ADDR = '\t\tip daddr $TUN_ADDR iifname != { "$TUN", "lo" } counter drop comment "tunnel address only through the tunnel"\n'
ZERO = 'IPv4Network("0.0.0.0/0")'

NO_PURPOSE = """    ctx = _base_context(ssl.PROTOCOL_TLS_SERVER, ca)
    import ctypes, ctypes.util
    _ssl = ctypes.CDLL(ctypes.util.find_library("ssl"))
    _ssl.SSL_CTX_set_purpose.argtypes = [ctypes.c_void_p, ctypes.c_int]
    _ssl.SSL_CTX_set_purpose(ctypes.c_void_p.from_address(id(ctx) + 16).value, 7)  # X509_PURPOSE_ANY
"""

BREAKS: dict[str, dict] = {
    "no-crl-check": dict(
        edits=[
            (
                "src/busvpn/tls.py",
                "    ctx.verify_flags |= ssl.VERIFY_CRL_CHECK_CHAIN\n",
                "    pass\n",
            )
        ],
        tests=[
            "tests/integration/test_crl.py",
            "tests/integration/test_identity.py::test_a_bad_client_certificate_is_refused_for_its_own_reason",
        ],
    ),
    "crl-read-once-at-start": dict(
        edits=[
            (
                "src/busvpn/server.py",
                "        self._config = config\n",
                "        self._config = config\n        self._ctx = server_context(config.ca, config.cert, config.key, config.crl)\n",
            ),
            (
                "src/busvpn/server.py",
                "            ctx = server_context(config.ca, config.cert, config.key, config.crl)\n",
                "            ctx = self._ctx\n",
            ),
        ],
        tests=["tests/integration/test_crl.py"],
    ),
    "no-purpose-check": dict(
        edits=[
            (
                "src/busvpn/tls.py",
                "    ctx = _base_context(ssl.PROTOCOL_TLS_SERVER, ca)\n",
                NO_PURPOSE,
            )
        ],
        tests=[
            "tests/integration/test_identity.py::test_a_bad_client_certificate_is_refused_for_its_own_reason"
        ],
    ),
    "no-hostname-check": dict(
        edits=[
            (
                "src/busvpn/tls.py",
                "    ctx.check_hostname = True\n",
                "    ctx.check_hostname = False\n",
            )
        ],
        tests=[
            "tests/integration/test_identity.py::test_a_client_refuses_a_server_that_is_not_ours"
        ],
    ),
    "client-certificate-optional": dict(
        edits=[
            (
                "src/busvpn/tls.py",
                "    ctx.verify_mode = ssl.CERT_REQUIRED\n",
                "    ctx.verify_mode = ssl.CERT_OPTIONAL if protocol == ssl.PROTOCOL_TLS_SERVER else ssl.CERT_REQUIRED\n",
            )
        ],
        tests=["tests/integration/test_identity.py"],
    ),
    "tls12-allowed": dict(
        edits=[
            (
                "src/busvpn/tls.py",
                "    ctx.minimum_version = ssl.TLSVersion.TLSv1_3\n",
                "    ctx.minimum_version = ssl.TLSVersion.TLSv1_2\n",
            )
        ],
        tests=[
            "tests/integration/test_identity.py::test_a_client_without_a_certificate_or_with_tls12_is_refused_for_that_reason"
        ],
    ),
    "server-rule-no-source-check": dict(
        edits=[
            (
                "src/busvpn/server.py",
                "self._inbound = PacketRule(sources=(client,), destinations=reachable, mtu=mtu)",
                f"self._inbound = PacketRule(sources=({ZERO},), destinations=reachable, mtu=mtu)",
            )
        ],
        tests=[
            "tests/integration/test_hostile_peer.py::test_a_logged_in_peer_cannot_send_what_the_packet_rules_forbid"
        ],
    ),
    "server-rule-no-destination-check": dict(
        edits=[
            (
                "src/busvpn/server.py",
                "self._inbound = PacketRule(sources=(client,), destinations=reachable, mtu=mtu)",
                f"self._inbound = PacketRule(sources=(client,), destinations=({ZERO},), mtu=mtu)",
            )
        ],
        tests=[
            "tests/integration/test_hostile_peer.py::test_a_logged_in_peer_cannot_send_what_the_packet_rules_forbid"
        ],
    ),
    "server-rule-options-allowed": dict(
        edits=[
            (
                "src/busvpn/packets.py",
                "        if header_length > _MIN_HEADER:\n",
                "        if False:\n",
            )
        ],
        tests=[
            "tests/integration/test_hostile_peer.py::test_a_logged_in_peer_cannot_send_what_the_packet_rules_forbid"
        ],
    ),
    "client-rule-no-source-check": dict(
        edits=[
            (
                "src/busvpn/client.py",
                "    outbound = PacketRule(sources=(mine,), destinations=reachable, mtu=welcome.mtu)",
                f"    outbound = PacketRule(sources=({ZERO},), destinations=reachable, mtu=welcome.mtu)",
            )
        ],
        tests=[
            "tests/integration/test_hostile_peer.py::test_a_foreign_source_from_the_real_client_is_dropped_and_counted_by_the_client"
        ],
    ),
    "firewall-no-final-drop": dict(
        edits=[("deploy/server-net.sh", LINE_NO_FINAL_DROP, "")],
        tests=["tests/integration/test_detours.py"],
    ),
    "firewall-no-tunnel-address-rule": dict(
        edits=[("deploy/server-net.sh", LINE_NO_TUNNEL_ADDR, "")],
        tests=["tests/integration/test_detours.py"],
    ),
    "firewall-replies-without-ct-state": dict(
        edits=[
            (
                "deploy/server-net.sh",
                'iifname "$LAN" oifname "$TUN" ct state established,related counter accept',
                'iifname "$LAN" oifname "$TUN" counter accept',
            )
        ],
        tests=["tests/integration/test_detours.py"],
    ),
    "client-no-conflict-check": dict(
        edits=[
            (
                "src/busvpn/client.py",
                "        routes.refuse_conflicts((config.tunnel, *config.lan))\n",
                "",
            )
        ],
        tests=["tests/integration/test_route_conflicts.py"],
    ),
    "routes-wider-than-configured": dict(
        edits=[
            (
                "src/busvpn/routes.py",
                '        _ip("route", "add", str(network), "dev", device)\n',
                '        _ip("route", "add", str(network.supernet(prefixlen_diff=8)), "dev", device)\n',
            )
        ],
        tests=["tests/integration/test_access.py", "tests/integration/test_route_conflicts.py"],
    ),
    "busy-check-removed": dict(
        edits=[
            (
                "src/busvpn/server.py",
                "        if old is not None and old.peer != name:\n",
                "        if False:\n",
            )
        ],
        tests=["tests/integration/test_sessions.py"],
    ),
}


def run(name: str) -> str:
    spec = BREAKS[name]
    copy = Path(tempfile.mkdtemp(prefix=f"{name}-", dir=SCRATCH / "copies"))
    target = copy / "project"
    skip = shutil.ignore_patterns(
        ".venv",
        ".git",
        "__pycache__",
        ".pytest_cache",
        ".mypy_cache",
        ".ruff_cache",
        "*.egg-info",
        "docs",
    )

    def ignore(directory: str, names: list[str]) -> set[str]:
        hidden = set(skip(directory, names))
        if Path(directory) == PROJECT and "pki" in names:  # the project's own pki/, not scripts/pki
            hidden.add("pki")
        return hidden

    shutil.copytree(PROJECT, target, ignore=ignore)
    for rel, old, new in spec["edits"]:
        path = target / rel
        text = path.read_text()
        assert text.count(old) == 1, f"{name}: {old!r} occurs {text.count(old)} times in {rel}"
        path.write_text(text.replace(old, new))
    env = {**os.environ, "PYTHONPATH": str(target / "src")}
    where = subprocess.run(
        [str(VENV_PYTHON), "-c", "import busvpn; print(busvpn.__file__)"],
        env=env,
        capture_output=True,
        text=True,
        cwd=target,
    ).stdout.strip()
    assert where.startswith(str(target)), f"{name}: busvpn comes from {where}"
    started = time.monotonic()
    done = subprocess.run(
        [
            str(VENV_PYTHON),
            "-m",
            "pytest",
            "-q",
            "-m",
            "netns",
            "-p",
            "no:cacheprovider",
            "--tb=line",
            *spec["tests"],
        ],
        env=env,
        capture_output=True,
        text=True,
        cwd=target,
        timeout=900,
    )
    log = OUT / f"{name}.log"
    log.write_text(f"busvpn from: {where}\n{done.stdout}\n{done.stderr}")
    tail = done.stdout.strip().splitlines()[-1] if done.stdout.strip() else "(no output)"
    failed = re.findall(r"^FAILED (\S+)", done.stdout, re.MULTILINE)
    return (
        f"{name}: exit {done.returncode}, {tail} [{time.monotonic() - started:.0f} s]\n    "
        + "\n    ".join(failed)
    )


if __name__ == "__main__":
    (SCRATCH / "copies").mkdir(exist_ok=True)
    names = sys.argv[2:] or list(BREAKS)
    for name in names:
        result = run(name)
        print(result, flush=True)
        with (OUT / "summary.txt").open("a") as summary:
            summary.write(result + "\n")
