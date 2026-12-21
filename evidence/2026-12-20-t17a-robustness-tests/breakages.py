# ruff: noqa: E501  (the edits quote lines of the product verbatim)
"""Deliberate breakages of the product on copies of the project; the T17a tests must go red.

    .venv/bin/python evidence/2026-12-20-t17a-robustness-tests/breakages.py <scratch-dir> [name ...]

Needs the lab (sudo -n) and about 9 minutes for all of them. Nothing in the project is changed.

For each breakage: a fresh copy of `src tests scripts lab config deploy pyproject.toml` in
<scratch-dir>/copies, edits of the product (and, for the last one, of the copy's tests, to look at
one assertion alone), and the tests that are supposed to notice, run from the copy with
PYTHONPATH pointing into the copy. `lab/.lock` of the copy is a symlink to the project's lock, so
a run of the copy and a run of the project never use the lab at the same time. Writes one log per
breakage and a summary table to <scratch-dir>/breaks-out.
"""

import os
import re
import shutil
import subprocess
import sys
import time
from pathlib import Path

PROJECT = Path(__file__).resolve().parents[2]
SCRATCH = Path(sys.argv[1])  # an empty directory of your own: the copies and the logs go there
VENV_PYTHON = PROJECT / ".venv" / "bin" / "python"
OUT = SCRATCH / "breaks-out"
OUT.mkdir(exist_ok=True)
COPIED = ("src", "tests", "scripts", "lab", "config", "deploy", "pyproject.toml")

RECONNECT = "tests/integration/test_reconnect.py"
ROUTE_WATCH = "tests/integration/test_route_watch.py"
POLL_OFF = (
    "src/busvpn/routes.py",
    '        """Call it when fileno() is readable. One check if the kernel has reported a change."""\n        if self._drain()',
    '        """Call it when fileno() is readable. One check if the kernel has reported a change."""\n        return  # BREAKAGE\n        if self._drain()',
)
DROP_ROUTES = (
    "src/busvpn/client.py",
    "        login = _reconnect(config, ctx, first, watch)\n",
    "        import subprocess\n"
    '        subprocess.run(["/usr/sbin/ip", "route", "del", "10.10.20.0/24", "dev", tun.name], check=False)  # BREAKAGE\n'
    "        login = _reconnect(config, ctx, first, watch)\n"
    '        subprocess.run(["/usr/sbin/ip", "route", "add", "10.10.20.0/24", "dev", tun.name], check=False)  # put back\n',
)

BREAKS: dict[str, dict] = {
    "backoff-never-retries": dict(
        edits=[
            ("src/busvpn/client.py", "RETRY_FIRST = 1.0", "RETRY_FIRST = 1e5"),
            ("src/busvpn/client.py", "RETRY_LONGEST = 30.0", "RETRY_LONGEST = 1e5"),
        ],
        tests=[RECONNECT],
    ),
    "busy-is-not-final": dict(
        edits=[
            (
                "src/busvpn/client.py",
                'CloseReason.BUSY: ("the server is busy, another client is connected", True)',
                'CloseReason.BUSY: ("the server is busy, another client is connected", False)',
            )
        ],
        tests=[RECONNECT, "tests/integration/test_sessions.py"],
    ),
    "refusal-is-not-final": dict(
        edits=[
            (
                "src/busvpn/link.py",
                "return LinkClosed(refusal, refusal, final=not handshake)",
                "return LinkClosed(refusal, refusal, final=False)",
            )
        ],
        tests=[RECONNECT, "-k", "revoked"],
    ),
    "every-end-is-code-4": dict(
        edits=[
            (
                "src/busvpn/cli.py",
                "return EXIT_FINAL if end.final else EXIT_CAN_RETRY",
                "return EXIT_FINAL",
            )
        ],
        tests=[RECONNECT, "-k", "first_attempt"],
    ),
    "no-dead-peer-detection": dict(
        edits=[("src/busvpn/session.py", "DEAD_AFTER = 15.0", "DEAD_AFTER = 1e5")],
        tests=[RECONNECT, "-k", "wan_cut or revoked or place_taken"],
    ),
    "route-watch-poll-does-nothing": dict(edits=[POLL_OFF], tests=[ROUTE_WATCH]),
    "wait-does-not-watch-the-routes": dict(
        edits=[
            (
                "src/busvpn/client.py",
                "        selector.register(watch, EVENT_READ, _WATCH)\n        if source is not None:",
                "        if source is not None:",
            )
        ],
        tests=[ROUTE_WATCH],
    ),
    "every-route-change-ends-the-client": dict(
        edits=[
            (
                "src/busvpn/routes.py",
                "        if self._drain() and self._check is not None:\n            try:",
                '        if self._drain() and self._check is not None:\n            raise RouteError(f"a route changed. The VPN has stopped: traffic for {self._unprotected} is not protected now")\n            try:',
            )
        ],
        tests=[ROUTE_WATCH],
    ),
    # The client drops its LAN route while the connection is down and puts it back after the
    # reconnect, and the route watch is off. The first assertion that notices is the comparison of
    # tun0 and the routes with the connected state.
    "routes-dropped-while-interrupted": dict(
        edits=[POLL_OFF, DROP_ROUTES],
        tests=[RECONNECT, "-k", "wan_cut"],
    ),
    # The same, with the assertions that notice it before the capture switched off (in the copy of
    # the tests), to see the capture check alone: three plaintext pings on the WAN.
    "routes-dropped-and-only-the-capture-looks": dict(
        edits=[
            POLL_OFF,
            DROP_ROUTES,
            (
                RECONNECT,
                '    assert lab.net_state("client") == connected, "the client changed tun0 or its routes"\n',
                "    pass\n",
            ),
            (
                RECONNECT,
                '    assert routed[0]["dev"] == "tun0", "private traffic would not go into tun0 during the cut"\n',
                "    pass\n",
            ),
            (RECONNECT, "int(discarded[1]) >= 6", "int(discarded[1]) >= 0"),
            (
                RECONNECT,
                "private_frames(tun_pcap, t_cut, t_fix) >= 9",
                "private_frames(tun_pcap, t_cut, t_fix) >= 0",
            ),
        ],
        tests=[RECONNECT, "-k", "wan_cut"],
    ),
}


def run(name: str) -> str:
    spec = BREAKS[name]
    target = SCRATCH / "copies" / name
    target.mkdir(parents=True)
    for item in COPIED:
        source = PROJECT / item
        if source.is_dir():
            shutil.copytree(source, target / item, ignore=shutil.ignore_patterns("__pycache__"))
        else:
            shutil.copy2(source, target / item)
    lock = target / "lab" / ".lock"
    lock.unlink(missing_ok=True)
    lock.symlink_to(PROJECT / "lab" / ".lock")
    for rel, old, new in spec["edits"]:
        path = target / rel
        text = path.read_text()
        assert text.count(old) == 1, f"{name}: {old!r} occurs {text.count(old)} times in {rel}"
        path.write_text(text.replace(old, new))
    env = {**os.environ, "PYTHONPATH": str(target / "src"), "PYTHONDONTWRITEBYTECODE": "1"}
    where = subprocess.run(
        [str(VENV_PYTHON), "-B", "-c", "import busvpn; print(busvpn.__file__)"],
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
            "-B",
            "-m",
            "pytest",
            "-q",
            "-p",
            "no:cacheprovider",
            "--tb=line",
            "-rf",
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
        f"{name}: exit {done.returncode}, {tail} [{time.monotonic() - started:.0f} s], copy {target}\n    "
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
