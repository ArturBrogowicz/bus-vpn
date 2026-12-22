#!/usr/bin/env python3
"""T23, stage 1: the rehearsal of client.py and server.py in the namespace lab.

    sudo -n .venv/bin/python -B evidence/2026-12-21-t23-two-machines/rehearse.py [--label NAME]
        [--quick] [--client-break NAME] [--server-break NAME]

This is lab code and not part of the run between the two machines. It builds the lab (down, up,
check, as T19 and T20 do), starts the lab's own server, gateway and a web page in the LAN host,
runs `server.py` against that server (threads, in this process) and `client.py` inside `vl-client`
with the lab's addresses, then `crosscheck.py` on the two results. It prints what they print, and
one verdict of its own for what the lab must show afterwards: no namespace, no temporary
directory, no key log, the real system unchanged.

It takes lab/.lock itself (do not put `flock` around it) and needs root, because the scripts under
test run as root. Exit code 0: everything passed. 1: a check failed. 2: the rehearsal broke.
"""

from __future__ import annotations

import argparse
import fcntl
import json
import os
import re
import secrets
import shutil
import signal
import subprocess
import sys
import tempfile
import threading
import time
from collections.abc import Callable
from datetime import datetime
from pathlib import Path
from types import FrameType

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
sys.path.insert(0, str(ROOT / "tests"))
sys.path.insert(0, str(HERE))

import pytest  # noqa: E402  (the harness reports its failures through pytest.fail)
import server  # noqa: E402
from conftest import Pki  # noqa: E402
from integration.harness import (  # noqa: E402
    BUSVPN,
    CLIENT_WAN,
    LAN_HOST,
    LOCK_FILE,
    PAGE_MARKER,
    PORT,
    SERVER_WAN,
    TUNNEL_CLIENT,
    Lab,
    Program,
    _toml,
    remove_lab,
)

SIGNALS = (signal.SIGINT, signal.SIGTERM, signal.SIGHUP)

# What each deliberate damage must break, decided from what it damages and not from what was seen
# afterwards: exactly these checks fail, on the side that has them, and nothing else.
# For each deliberate damage: the checks that must fail on the client, on the server and in the
# crosscheck. Each set is the check that the damage is aimed at plus the checks that look at the
# same fault from the other side (a ping that goes around the tunnel is also missing at the LAN
# host). X0 is always there: it fails when either side's own checks fail. Anything that is not in
# the set is a failure that the damage must not cause.
EXPECT: dict[str, tuple[set[str], set[str], set[str]]] = {
    "ping-around-tunnel": ({"V2.1", "V2.2"}, {"SV3", "SV4"}, {"X0", "X9"}),
    "ping-via-default-route": ({"V2.1", "V2.2"}, {"SV3", "SV4"}, {"X0", "X9"}),
    "control-in-tunnel": ({"V2.3"}, set(), {"X0", "X9"}),
    "no-key-log": ({"V3.1", "V3.2", "V3.3", "V3.4"}, set(), {"X0"}),
    "keep-keylog": ({"K1"}, set(), {"X0"}),
    "tunnel-bypass": ({"R1", "R4", "R5"}, {"SV3"}, {"X0", "X6", "X7", "X8"}),
    "baseline-through-tunnel": ({"R2", "R5"}, set(), {"X0", "X6", "X7", "X8"}),
    "busy-vm": ({"R6"}, set(), {"X0"}),
    "leave-iperf3": (set(), {"SF3"}, {"X0"}),
    "change-node": (set(), {"SF2"}, {"X0"}),
}

# Changes to a finished pair of results, to see that crosscheck.py notices each.
MUTATIONS = {
    "counters": ("one packet more in a 'from client' count of the server's journal", {"X3"}),
    # The sessions are paired in the order of their start, so a missing one shifts all later ones.
    "session-missing": (
        "one 'session started' line less in the server's journal",
        {"X1", "X2", "X3"},
    ),
    "extra-iperf": ("one more connection in the LAN host's iperf3 log", {"X6"}),
    "nat": (
        "a connection from the server's own address in the LAN host's iperf3 log",
        {"X7"},  # the number of connections stays the same, one source is wrong
    ),
    "marker": ("one marker echo reply less in the server's results", {"X9"}),
    "cipher": ("another cipher suite in the server's journal", {"X4"}),
}
LOCK_WAIT = 120.0


def take_lock() -> int:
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
    for number in SIGNALS:
        signal.signal(number, signal.SIG_IGN)
    raise KeyboardInterrupt


def make_pki(private: Path) -> Pki:
    """A throwaway PKI made by the project's script. The root passphrase is random, never shown."""
    passphrase = private / "root-ca.pass"
    passphrase.write_text(secrets.token_urlsafe(24) + "\n")
    passphrase.chmod(0o600)
    old = os.umask(0o022)  # trust files that the group can write are refused (F13)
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


def real_system() -> dict[str, str]:
    def out(*command: str) -> str:
        return subprocess.run(command, capture_output=True, text=True, timeout=10).stdout

    return {
        "ip -br link": out("ip", "-br", "link"),
        "ip route": out("ip", "route"),
        "ip_forward": Path("/proc/sys/net/ipv4/ip_forward").read_text(),
        "nft": out("/usr/sbin/nft", "list", "ruleset"),
        "netns": out("ip", "netns", "list"),
    }


def tee(command: list[str], path: Path, during: Callable[[int], None] | None = None) -> int:
    """Run a command, show its output as it comes and keep it in a file. `during` runs in a
    thread with the pid of the command, for a test that signals it."""
    with path.open("w") as kept:
        proc = subprocess.Popen(
            command,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            text=True,
        )
        assert proc.stdout is not None
        if during:
            threading.Thread(target=during, args=(proc.pid,), daemon=True).start()
        for line in proc.stdout:
            print(line, end="", flush=True)
            kept.write(line)
        return proc.wait()


def node(name: str) -> list[str]:
    """A command in a namespace of the lab. Root runs it, so no sudo and no wrapper: the program
    that starts is the program that gets the signal."""
    return ["ip", "netns", "exec", f"vl-{name}"]


class LabTarget:
    """The server and the LAN host of the lab, in the place of the two systemd units. What the units
    do on the real VM (the LAN host and its web page, the firewall and forwarding of
    deploy/server-net.sh, `busvpn server`) is done here by the harness, in the same order."""

    wan_if = "eth0"
    lan_if = "lan0"

    def __init__(self, lab: Lab) -> None:
        self.lab = lab
        self.node = node("server")
        self.lan = node("lan")
        self.server: Program | None = None
        self.web: Program | None = None
        self.gateway = False

    def units(self) -> dict[str, str]:
        return {
            "busvpn-server (lab)": "active" if self.server and self.server.alive else "inactive",
            "busvpn-lan (lab)": "active" if self.web and self.web.alive else "inactive",
        }

    def start(self) -> None:
        self.lab.gateway("up")
        self.gateway = True
        self.web = self.lab.web_server()
        self.server = self.lab.server(listen=SERVER_WAN)

    def stop(self) -> None:
        if self.server and self.server.alive:
            self.server.stop()
        if self.web and self.web.alive:
            self.web.stop()
        if self.gateway:
            self.lab.gateway("down")
            self.gateway = False

    def main_pid(self) -> int:
        assert self.server is not None
        return self.server.pid

    def alive(self) -> bool:
        return bool(self.server and self.server.alive)

    def log(self, since: float, iso: bool = False) -> str:
        """What the two units would have in the journal: the server and the web server."""
        return "\n".join(p.log for p in (self.server, self.web) if p)


class Rehearsal:
    def __init__(self, args: argparse.Namespace, out: Path, private: Path) -> None:
        self.args = args
        self.out = out
        self.private = private
        self.lab: Lab | None = None
        self.results: list[tuple[str, bool, str]] = []
        self.keylog_seen = ""

    def verdict(self, ident: str, ok: bool, text: str) -> None:
        self.results.append((ident, ok, text))
        print(f"{'PASS' if ok else 'FAIL'}  {ident:<6} {text}", flush=True)

    def client_config(self, pki: Pki) -> Path:
        cert, key = pki.client("client1")
        values: dict[str, str | int | list[str]] = {
            "server": SERVER_WAN,
            "port": PORT,
            "server_name": "vpn.bus.lab",
            "tun": "tun0",
            "tunnel": "10.10.10.0/24",
            "lan": ["10.10.20.0/24"],
            "ca": str(pki.ca),
            "cert": str(cert),
            "key": str(key),
        }
        path = self.private / "client.toml"
        path.write_text(_toml(values))
        return path

    def client_command(self, config: Path) -> list[str]:
        """client.py inside vl-client, with the lab's names where the real VM has its own."""
        a = self.args
        command = [*node("client"), sys.executable, "-B", str(HERE / "client.py")]
        command += ["--server", SERVER_WAN, "--wan-if", "eth0", "--tun-if", "tun0"]
        command += ["--busvpn", str(BUSVPN), "--config", str(config)]
        command += ["--page-text", PAGE_MARKER, "--unit-dirs", "/nonexistent"]
        command += ["--out-dir", str(self.out / "client"), "--scp-to", "nobody@lab:"]
        if a.quick:
            command.append("--quick")
        if a.client_break:
            command += ["--break", a.client_break]
        return command

    def server_options(self) -> argparse.Namespace:
        a = self.args
        argv = ["run", "--out", str(self.out / "server"), "--client-ip", CLIENT_WAN]
        argv += ["--client-name", "client1", "--server-ip", SERVER_WAN, "--wan-if", "eth0"]
        argv += ["--lan-if", "lan0", "--lan-host", LAN_HOST, "--tunnel-client", TUNNEL_CLIENT]
        argv += ["--timeout-min", "20", "--tar-dir", str(self.out / "tar-drop")]
        if a.server_break:
            argv += ["--break", a.server_break]
        return server.parse_args(argv)

    def run(self) -> None:
        args = self.args
        pki = make_pki(self.private)
        lab = Lab(self.out / "lab", pki)
        self.lab = lab
        for sub in ("lab", "client", "tar-drop"):
            (self.out / sub).mkdir(exist_ok=True)
        lab.up()
        config = self.client_config(pki)
        target = LabTarget(lab)
        options = self.server_options()
        stop = threading.Event()
        code: list[int] = []
        thread = threading.Thread(
            target=lambda: code.append(server.serve(options, target, stop, real=False))
        )
        thread.start()
        dropped = False
        try:
            self.wait_ready(thread)
            if args.split_default:
                self.split_default()
            during = self.signal_twice if args.interrupt_client else None
            client_code = tee(self.client_command(config), self.out / "client-console.txt", during)
            tars = sorted((self.out / "client").glob("t23-client-*.tar"))
            if tars and not args.interrupt_client:
                shutil.copyfile(tars[-1], self.out / "tar-drop" / tars[-1].name)  # what scp does
                dropped = True
        finally:
            stop_file = self.out / "server" / "STOP"
            if not dropped:
                stop_file.touch()
            thread.join(240)
            if thread.is_alive():  # the tar never arrived
                stop_file.touch()
                thread.join(60)
            stop.set()
        if args.interrupt_client:
            self.interrupted(client_code)
            return
        server_code = code[0] if code else 2
        name = args.client_break or args.server_break
        if args.split_default:
            console = (self.out / "client-console.txt").read_text()
            self.verdict(
                "SD1",
                "dummy0 (the interface of the default route" in console
                and "the route to 10.10.20.2 leads through dummy0" in console,
                "the client's default route was on dummy0 and its host-only interface was eth0: "
                "the capture on the default route's interface and the control after the end ran "
                "on dummy0, as they have to on the real client VM",
            )
        self.verdict(
            "client",
            client_code == (1 if args.client_break else 0),
            f"client.py ended with exit code {client_code} "
            f"(expected {1 if args.client_break else 0})",
        )
        self.verdict(
            "server",
            server_code == (1 if name else 0),
            f"server.py (with the crosscheck at its end) ended with exit code {server_code} "
            f"(expected {1 if name else 0})",
        )
        got = (
            failed_in(self.out / "client-console.txt"),
            failed_in(self.out / "server" / "verdicts.txt"),
            failed_in(self.out / "server" / "crosscheck.txt"),
        )
        want = EXPECT[name] if name else (set(), set(), set())
        self.verdict(
            "B" if name else "ALL",
            got == want and (self.out / "server" / "crosscheck.txt").exists(),
            (f"--break {name}: " if name else "no damage: ")
            + f"the checks that failed are, on the client {sorted(got[0])}, on the server "
            f"{sorted(got[1])}, in the crosscheck {sorted(got[2])}; expected {sorted(want[0])}, "
            f"{sorted(want[1])}, {sorted(want[2])}",
        )

    def split_default(self) -> None:
        """The client VM probably has its default route on another interface than the host-only
        one (enp0s3 and enp0s8). The lab client has only eth0, so a dummy interface takes the
        default route here, with no ARP so that what is sent into it is lost, as it is behind a
        gateway that does not know the private network. The route to the server stays on eth0."""

        def ip(*words: str) -> str:
            done = subprocess.run(
                [*node("client"), "ip", *words], capture_output=True, text=True, check=True
            )
            return done.stdout

        default = ip("-4", "route", "show", "default").split()
        gateway = default[default.index("via") + 1]
        ip("link", "add", "dummy0", "type", "dummy")
        ip("link", "set", "dummy0", "arp", "off", "up")
        ip("addr", "add", "192.0.2.2/24", "dev", "dummy0")
        ip("route", "add", f"{SERVER_WAN}/32", "via", gateway, "dev", "eth0")
        ip("route", "replace", "default", "dev", "dummy0")

    def signal_twice(self, pid: int) -> None:
        """Ctrl+C, and Ctrl+C again at once, while the key log exists: the cleanup must not be cut
        short by the second one. Waits for the key log, not for a time."""
        deadline = time.monotonic() + 90
        while time.monotonic() < deadline:
            logs = list(Path(tempfile.gettempdir()).glob("t23-*/secret/session-keys.txt"))
            if logs and logs[0].stat().st_size > 0:
                self.keylog_seen = f"{logs[0].stat().st_size} bytes"
                break
            time.sleep(0.05)  # until the client has written the key log
        else:
            return
        if self.args.interrupt_client == "sigkill":
            os.kill(pid, signal.SIGKILL)
            return
        for _ in range(2):
            os.kill(pid, signal.SIGINT)
            time.sleep(0.3)

    def interrupted(self, client_code: int) -> None:
        """What a client that was interrupted during phase A has left."""
        found = [p for p in Path(tempfile.gettempdir()).glob("t23-*/**/*") if p.is_file()]
        stray = subprocess.run(
            ["ip", "netns", "pids", "vl-client"], capture_output=True, text=True
        ).stdout.split()
        links = subprocess.run(
            [*node("client"), "ip", "-br", "link"], capture_output=True, text=True
        ).stdout
        if self.args.interrupt_client == "sigkill":
            # The control: a client that is killed cannot clean up, and then this test has to see
            # the key log. Without it the checks of the other run would prove nothing.
            seen = self.keylog_seen or "it never appeared"
            self.verdict(
                "I3",
                bool(self.keylog_seen) and any(p.name == "session-keys.txt" for p in found),
                f"negative control, SIGKILL while the key log existed ({seen}): the test sees what "
                f"is left under /tmp/t23-*: {[str(p) for p in found]}",
            )
            for directory in Path(tempfile.gettempdir()).glob("t23-*"):  # the killed client's
                shutil.rmtree(directory, ignore_errors=True)
            left = list(Path(tempfile.gettempdir()).glob("t23-*"))
            self.verdict(
                "I4", not left, f"the leftovers of the killed client are deleted: {left or 'yes'}"
            )
            return
        self.verdict(
            "I1",
            bool(self.keylog_seen) and client_code == 2,
            f"the client was sent SIGINT twice (0.3 s apart) while its key log existed "
            f"({self.keylog_seen or 'it never appeared'}); it ended with exit code {client_code} "
            "(2: the run did not complete)",
        )
        self.verdict(
            "I2",
            not found and not stray and "tun0" not in links,
            f"afterwards: files left under /tmp/t23-*: {found or 'none'}; processes still in the "
            f"namespace of the client: {stray or 'none'}; "
            f"tun0 {'EXISTS' if 'tun0' in links else 'gone'}",
        )

    def wait_ready(self, thread: threading.Thread) -> None:
        verdicts = self.out / "server" / "verdicts.txt"
        deadline = time.monotonic() + 90
        while time.monotonic() < deadline:
            if verdicts.exists() and "READY:" in verdicts.read_text():
                return
            if not thread.is_alive():
                raise RuntimeError("server.py ended before it was ready")
            time.sleep(0.2)  # until the server side says READY
        raise RuntimeError("server.py was not ready within 90 s")


def failed_in(path: Path) -> set[str]:
    """The checks that a file of verdicts (or a console log that holds them) says failed."""
    found = re.findall(r"^FAIL\s+(\S+)", path.read_text(), re.MULTILINE)
    return set(found)


def mutate(args: argparse.Namespace) -> int:
    """crosscheck.py on a copy of finished results with one thing changed. Reads and writes only
    in a private temporary directory; needs neither root nor the lab."""
    run = args.from_run
    if run is None or not (run / "server" / "results.json").exists():
        print("--mutate needs --from-run runs/LABEL of a finished run", file=sys.stderr)
        return 2
    text, expected = MUTATIONS[args.mutate]
    work = Path(tempfile.mkdtemp(prefix="t23-mutate-"))
    try:
        for name in (
            "results.json",
            "journal.txt",
            "iperf3-lan.log",
            "iperf3-baseline.log",
            "cpu-samples.tsv",
            "verdicts.txt",
        ):
            shutil.copy(run / "server" / name, work / name)
        journal = (work / "journal.txt").read_text()
        results = json.loads((work / "results.json").read_text())
        lan = (work / "iperf3-lan.log").read_text()
        if args.mutate == "counters":
            journal = re.sub(
                r"from client: (\d+) packets",
                lambda m: f"from client: {int(m[1]) + 1} packets",
                journal,
                count=1,
            )
        elif args.mutate == "session-missing":
            journal = re.sub(r"^.*session started:.*\n", "", journal, count=1, flags=re.MULTILINE)
        elif args.mutate == "extra-iperf":
            lan += "Accepted connection from 10.10.10.2, port 55555\n"
        elif args.mutate == "nat":
            lan = lan.replace(
                "Accepted connection from 10.10.10.2", f"Accepted connection from {SERVER_WAN}", 1
            )
        elif args.mutate == "marker":
            results["marker_replies"] -= 1
        elif args.mutate == "cipher":
            journal = journal.replace("TLS_AES_256_GCM_SHA384", "TLS_AES_128_GCM_SHA256", 1)
        (work / "journal.txt").write_text(journal)
        (work / "results.json").write_text(json.dumps(results))
        (work / "iperf3-lan.log").write_text(lan)
        tars = sorted((run / "client").glob("t23-client-*.tar"))
        command = [sys.executable, "-B", str(HERE / "crosscheck.py")]
        command += ["--client-tar", str(tars[-1]), "--server-dir", str(work)]
        print(f"MUTATION {args.mutate}: {text}; crosscheck must fail exactly {sorted(expected)}")
        code = tee(command, work / "console.txt")
        failed = failed_in(work / "console.txt")
        ok = failed == expected and code == 1
        verdict = "PASS" if ok else "FAIL"
        print(
            f"{verdict}  M-{args.mutate}  crosscheck failed {sorted(failed)}, expected "
            f"{sorted(expected)} (exit {code})"
        )
        return 0 if ok else 1
    finally:
        shutil.rmtree(work, ignore_errors=True)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--label", default=datetime.now().strftime("%Y%m%d-%H%M%S"))
    parser.add_argument("--quick", action="store_true")
    parser.add_argument("--client-break", default=None)
    parser.add_argument("--server-break", default=None, choices=("leave-iperf3", "change-node"))
    parser.add_argument(
        "--interrupt-client",
        choices=("sigint", "sigkill"),
        help="sigint: Ctrl+C twice during phase A of the client. sigkill: the negative control, "
        "the client cannot clean up and the test must see what it leaves",
    )
    parser.add_argument(
        "--split-default",
        action="store_true",
        help="the default route of the client is on another interface than the one to the server",
    )
    parser.add_argument("--mutate", choices=sorted(MUTATIONS), help="needs --from-run")
    parser.add_argument("--from-run", type=Path, help="a finished run: runs/LABEL")
    args = parser.parse_args()
    if args.client_break and args.client_break not in EXPECT:
        parser.error(f"--client-break: one of {sorted(EXPECT)}")
    if args.mutate:
        return mutate(args)
    if os.geteuid() != 0:
        print("run it as root: sudo -n .venv/bin/python -B ...", file=sys.stderr)
        return 2
    out = HERE / "runs" / args.label
    if out.exists() and any(out.iterdir()):
        print(f"{out} exists and is not empty; choose another --label", file=sys.stderr)
        return 2
    out.mkdir(parents=True, exist_ok=True)
    if os.environ.get("SUDO_UID"):  # runs/ itself too: root has just made it
        os.chown(out.parent, int(os.environ["SUDO_UID"]), int(os.environ.get("SUDO_GID", 0)))
    for number in SIGNALS:
        signal.signal(number, interrupt)
    private = Path(tempfile.mkdtemp(prefix="t23rehearse-"))
    before = real_system()
    lock = -1
    locked = False
    rehearsal = Rehearsal(args, out, private)
    broke = False
    try:
        lock = take_lock()
        locked = True
        remove_lab()
        rehearsal.run()
    except (Exception, pytest.fail.Exception, KeyboardInterrupt) as exc:
        broke = True
        print(f"ERROR  the rehearsal broke: {type(exc).__name__}: {exc}", flush=True)
    finally:
        try:
            if rehearsal.lab:
                rehearsal.lab.teardown()
            if locked:
                remove_lab()
        except (Exception, pytest.fail.Exception) as exc:
            broke = True
            print(f"ERROR  the lab could not be removed: {exc}")
        shutil.rmtree(private, ignore_errors=True)
        if lock >= 0:
            os.close(lock)
    after = real_system()
    changed = [key for key in before if before[key] != after[key]]
    rehearsal.verdict("Z1", not changed, f"real system unchanged: {not changed} {changed}")
    left = sorted(Path(tempfile.gettempdir()).glob("t23-*")) + [private] * private.exists()
    rehearsal.verdict("Z2", not left, f"no temporary directory left: {left}")
    if os.environ.get("SUDO_UID"):
        subprocess.run(
            ["chown", "-R", f"{os.environ['SUDO_UID']}:{os.environ.get('SUDO_GID')}", str(out)]
        )
    bad = [ident for ident, ok, _ in rehearsal.results if not ok]
    (out / "rehearsal.txt").write_text(
        "".join(f"{'PASS' if ok else 'FAIL'}  {i:<6} {t}\n" for i, ok, t in rehearsal.results)
    )
    return 2 if broke else 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
