"""Harness for the integration tests: the real programs in a fresh namespace lab.

For the next test author. Fixtures are in conftest.py, tools and parsers in tools.py, questions to
a capture in wire.py, an example in test_tunnel.py.

    def test_something(lab):               # a new lab for this test: built, checked, removed
        server = lab.server()              # returns when it says "listening on"
        client = lab.client()              # returns when it says "connected to"
        lab.ping("client", "10.10.10.1")   # lab.run(node, ...) runs any command as root in a node
        client.stop()                      # SIGINT; exit code, log and pid stay available

* pytest runs as a normal user. Only single commands go through `sudo -n lab/netns-lab.sh`.
* `lab.start()` (and `server()`, `client()`, `capture()`, ...) returns when the `ready` pattern is
  in the log of the program. A program that exits first fails the test with its log. Every wait
  has a deadline: `wait_until()`, `Program.wait_for()`, `Program.wait_exit()`.
* Programs run as root. They are signalled with `kill` inside the lab, so `Program.pid` is the real
  PID of the program and not that of sudo. SIGINT works even if pytest was started with SIGINT
  ignored (a background job of a non-interactive shell).
* `Program.pause()` and `resume()` stop and continue a program (SIGSTOP, SIGCONT). Use them and not
  `send()`: sudo stops together with its command and needs its own SIGCONT. The lab resumes what
  a failed test left paused. Only a SIGKILL of pytest during a pause leaves a stopped root `sudo`
  behind (state T in `ps`, next to a zombie): end it with `sudo -n kill -CONT <pid>`.
* The logs of every program are attached to a failing test (conftest.py).
* What root writes is root-owned. Hand root a file that your user opened (`start(stdout=...)`),
  and start Python through ROOT_ENV (no .pyc files in src/), and nothing root-owned is left behind.
"""

from __future__ import annotations

import json
import re
import signal
import subprocess
import sys
import time
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import TYPE_CHECKING, Any, NamedTuple

import pytest

from .tools import (
    Capture,
    LinkWatch,
    PingResult,
    parse_ping,
    ping_command,
)

if TYPE_CHECKING:
    from conftest import Pki

ROOT = Path(__file__).resolve().parents[2]
LAB_SCRIPT = ROOT / "lab" / "netns-lab.sh"
LOCK_FILE = ROOT / "lab" / ".lock"
# The console script of the virtual environment that runs pytest.
BUSVPN = Path(sys.executable).parent / "busvpn"
# Root would otherwise write .pyc files into src/ and the virtual environment.
ROOT_ENV = ["env", "PYTHONDONTWRITEBYTECODE=1"]

# The addresses of the lab and of the tunnel (README.md, "Adresacja").
CLIENT_WAN = "198.51.100.2"
SERVER_WAN = "203.0.113.2"
TUNNEL_SERVER = "10.10.10.1"
TUNNEL_CLIENT = "10.10.10.2"
LAN_NET = "10.10.20.0/24"
PORT = 8443

# What a program logs when it can be used, and when a session of the server is over. If a message
# of the product changes, this is the place to follow it.
SERVER_READY = r"listening on "
CLIENT_READY = r"connected to "
SESSION_ENDED = r"session of '[^']*' ended: "

START_TIMEOUT = 15.0  # a program that has not said "ready" by then is broken

Config = Mapping[str, str | int | Sequence[str]]  # the values of a TOML file


def sudo_lab(*args: str) -> list[str]:
    """The only way into root: one command of the lab script at a time."""
    return ["sudo", "-n", str(LAB_SCRIPT), *args]


def wait_until[T](what: str, probe: Callable[[], T | None], timeout: float = 10.0) -> T:
    """Call probe() until it returns something true; fail with `what` after `timeout` seconds."""
    deadline = time.monotonic() + timeout
    while True:
        value = probe()
        if value:
            return value
        if time.monotonic() >= deadline:
            pytest.fail(f"timed out after {timeout:g} s waiting for {what}", pytrace=False)
        time.sleep(0.05)


def tail(text: str, lines: int = 40) -> str:
    return "\n".join(text.splitlines()[-lines:])


def _default_sigint() -> None:
    """Runs in the child before exec. A background job of a non-interactive shell starts with
    SIGINT ignored, and sudo, ip and the program would inherit that: `kill -INT` would do
    nothing."""
    signal.signal(signal.SIGINT, signal.SIG_DFL)


# ---- one program -----------------------------------------------------------------------------

# The first thing a program's wrapper prints is its own PID. `exec` keeps the PID, so it is the
# program's, not that of the shell, and not that of sudo, which Popen would give us.
_PID_WRAPPER = 'echo "harness-pid $$" >&2; exec "$@"'
_PID_LINE = re.compile(r"harness-pid (\d+)\n")


class Tunnel(NamedTuple):
    """What the `tunnel` fixture returns: the two programs, connected."""

    server: Program
    client: Program


@dataclass(frozen=True)
class Memory:
    rss_kib: int  # resident now
    peak_kib: int  # highest since the start, or since reset_peak()


class Program:
    """A program running as root in a node. Its output (stdout and stderr) is the log file."""

    def __init__(
        self, lab: Lab, node: str, name: str, argv: Sequence[str], log: Path, stdout: Path | None
    ) -> None:
        self.lab = lab
        self.node = node
        self.name = name
        self.log_path = log
        self.pid = 0
        self.paused = False
        log_file = log.open("wb")
        out_file = stdout.open("wb") if stdout else log_file
        try:
            self._proc = subprocess.Popen(
                [*sudo_lab("exec", node), "sh", "-c", _PID_WRAPPER, "sh", *argv],
                stdin=subprocess.DEVNULL,
                stdout=out_file,
                stderr=log_file,
                # An own session: Ctrl+C in the terminal reaches pytest only, which then stops the
                # programs in an orderly way (conftest.py).
                start_new_session=True,
                preexec_fn=_default_sigint,
            )
        finally:
            log_file.close()
            out_file.close()

    def __repr__(self) -> str:
        return f"<{self.name} pid={self.pid} in {self.node}>"

    # -- output

    @property
    def log(self) -> str:
        """Everything the program printed so far."""
        return _PID_LINE.sub("", self.log_path.read_text(errors="replace"), count=1)

    def failure_text(self, headline: str) -> str:
        return f"{headline}\n--- log of {self.name} ({self.log_path}) ---\n{tail(self.log)}"

    def wait_for(self, pattern: str, timeout: float = 10.0) -> re.Match[str]:
        """Wait until the regular expression is in the log. Fails at once, with the log, if the
        program exits first."""

        def probe() -> re.Match[str] | None:
            match = re.search(pattern, self.log, re.MULTILINE)
            if match is None and not self.alive:
                text = f"{self.name} exited ({self.returncode}) before {pattern!r}"
                pytest.fail(self.failure_text(text), pytrace=False)
            return match

        return wait_until(f"{pattern!r} in the log of {self.name}", probe, timeout)

    def learn_pid(self, timeout: float) -> None:
        def probe() -> int | None:
            match = _PID_LINE.search(self.log_path.read_text(errors="replace"))
            if match is None and not self.alive:
                text = f"{self.name} could not be started ({self.returncode})"
                pytest.fail(self.failure_text(text), pytrace=False)
            return int(match[1]) if match else None

        self.pid = wait_until(f"the pid of {self.name}", probe, timeout)

    # -- life and death

    @property
    def sudo_pid(self) -> int:
        """The PID of the sudo around the program, which `pid` is not."""
        return self._proc.pid

    @property
    def alive(self) -> bool:
        return self._proc.poll() is None

    @property
    def returncode(self) -> int | None:
        """The exit code of the program, which sudo passes on; negative: killed by that signal."""
        return self._proc.poll()

    def wait_exit(self, timeout: float = 15.0) -> int:
        try:
            return self._proc.wait(timeout)
        except subprocess.TimeoutExpired:
            pass  # reported below, outside the handler, so that the report has no chained errors
        pytest.fail(
            self.failure_text(f"{self.name} did not exit within {timeout:g} s"), pytrace=False
        )

    def send(self, sig: signal.Signals) -> None:
        """Send a signal to the program itself, not to sudo. For SIGSTOP see pause()."""
        assert sig is not signal.SIGSTOP, "use pause(): sudo stops with its command"
        self._kill(sig.name.removeprefix("SIG"))

    def pause(self) -> None:
        """Stop the program (SIGSTOP), as a peer that hangs looks from outside: the connection
        stays open and nothing is answered. Undo with resume(); the lab does it before removal."""
        self._kill("STOP")
        self.paused = True

    def _kill(self, name: str, *more_pids: int) -> None:
        if not self.alive:
            pytest.fail(self.failure_text(f"cannot send {name}, it has exited"), pytrace=False)
        self.lab.run(self.node, "kill", "-s", name, str(self.pid), *map(str, more_pids))

    def resume(self) -> None:
        # sudo stops itself when its command is stopped, and runs on only when it gets a SIGCONT
        # of its own. A SIGCONT to the program alone leaves a stopped root process behind.
        self._kill("CONT", self.sudo_pid)
        self.paused = False

    def stop(self, sig: signal.Signals = signal.SIGINT, timeout: float = 15.0) -> int:
        """Send a signal, wait for the program to exit and return its exit code."""
        self.send(sig)
        return self.wait_exit(timeout)

    # -- resources

    def memory(self) -> Memory:
        """Resident memory from /proc, which every user may read."""
        text = Path(f"/proc/{self.pid}/status").read_text()
        return Memory(_kib(text, "VmRSS"), _kib(text, "VmHWM"))

    def reset_peak(self) -> None:
        """Start the peak of memory() again from the current size (writing to /proc: root)."""
        self.lab.run(self.node, "sh", "-c", f"echo 5 > /proc/{self.pid}/clear_refs")


def _kib(text: str, key: str) -> int:
    match = re.search(rf"^{key}:\s+(\d+) kB", text, re.MULTILINE)
    assert match, f"{key} is not in /proc status"
    return int(match[1])


# ---- the lab ---------------------------------------------------------------------------------


def _toml(values: Config) -> str:
    """The few kinds of value that our configuration files hold. A JSON string is a TOML string."""
    return "".join(f"{key} = {json.dumps(value)}\n" for key, value in values.items())


def remove_lab() -> None:
    """`down` of the lab script, then proof that no namespace is left. Safe to call twice."""
    done = subprocess.run(
        sudo_lab("down"), capture_output=True, text=True, timeout=60, stdin=subprocess.DEVNULL
    )
    left = subprocess.run(["ip", "netns", "list"], capture_output=True, text=True, timeout=10)
    if done.returncode != 0 or "vl-" in left.stdout:
        text = f"the lab could not be removed ({done.returncode}):\n{done.stderr}\n{left.stdout}"
        pytest.fail(text)


class Lab:
    """One namespace lab for one test, and everything that runs in it."""

    def __init__(self, tmp: Path, pki: Pki) -> None:
        self.tmp = tmp  # logs, configuration files and captures of this test
        self.pki = pki
        self.programs: list[Program] = []

    # -- build and remove

    def up(self) -> None:
        """Build the lab and check it. `check` proves the starting condition of every test: the
        WAN works and the private LAN cannot be reached without the tunnel."""
        for command in ("up", "check"):
            done = subprocess.run(
                sudo_lab(command),
                capture_output=True,
                text=True,
                timeout=60,
                stdin=subprocess.DEVNULL,
            )
            if done.returncode != 0:
                text = f"lab {command} failed ({done.returncode}):\n{done.stdout}{done.stderr}"
                pytest.fail(text)

    def teardown(self) -> None:
        """Remove the lab, which ends every program in it, and fail if anything is left."""
        for program in self.programs:
            if program.paused and program.alive:
                program.resume()
        remove_lab()
        for program in self.programs:
            try:
                program.wait_exit(timeout=5)
            except pytest.fail.Exception:
                pytest.fail(f"{program!r} is still running after the lab was removed")

    # -- commands and programs

    def run(
        self, node: str, *argv: str, timeout: float = 30.0, check: bool = True
    ) -> subprocess.CompletedProcess[str]:
        """Run a command as root in a node and wait for it. It is killed after `timeout`."""
        # `timeout` inside the node ends the command itself; the limit of subprocess.run only
        # protects against a stuck sudo and would leave the command running.
        command = [*sudo_lab("exec", node), "timeout", "-k", "3", f"{timeout:g}", *argv]
        done = subprocess.run(
            command, capture_output=True, text=True, timeout=timeout + 15, stdin=subprocess.DEVNULL
        )
        shown = " ".join(argv)
        if done.returncode == 124:  # what `timeout` returns
            pytest.fail(f"`{shown}` in {node} timed out after {timeout:g} s", pytrace=False)
        if check and done.returncode != 0:
            text = f"`{shown}` in {node} failed ({done.returncode}):\n{done.stdout}{done.stderr}"
            pytest.fail(text, pytrace=False)
        return done

    def start(
        self,
        node: str,
        name: str,
        argv: Sequence[str],
        *,
        ready: str | None = None,
        timeout: float = START_TIMEOUT,
        stdout: Path | None = None,
    ) -> Program:
        """Start a program as root in a node. With `ready`, a regular expression, it returns when
        the log matches; without, as soon as the program runs. `stdout` is a file for the
        program's output instead of the log. The program lives until the lab is removed."""
        slug = re.sub(r"\W+", "-", name).strip("-")
        log = self.tmp / f"{len(self.programs):02d}-{slug}.log"
        program = Program(self, node, name, argv, log, stdout)
        # Registered before the first wait, so that a failure still shows its log.
        self.programs.append(program)
        program.learn_pid(timeout)
        if ready:
            program.wait_for(ready, timeout)
        return program

    def _busvpn(self, role: str, values: Config, args: Sequence[str]) -> list[str]:
        path = self.tmp / f"{role}-{len(self.programs)}.toml"
        path.write_text(_toml(values))
        return [*ROOT_ENV, str(BUSVPN), role, "--config", str(path), *args]

    def server(self, **config: str | int | Sequence[str]) -> Program:
        """`busvpn server`. `config` replaces keys of its configuration file (see config/)."""
        cert, key = self.pki.server
        values: dict[str, str | int | Sequence[str]] = {
            "listen": "0.0.0.0",
            "port": PORT,
            "tun": "tun0",
            "server_address": f"{TUNNEL_SERVER}/24",
            "client_address": TUNNEL_CLIENT,
            "mtu": 1400,
            "lan": [LAN_NET],
            "ca": str(self.pki.ca),
            "cert": str(cert),
            "key": str(key),
            "crl": str(self.pki.crl),
        }
        values.update(config)
        argv = self._busvpn("server", values, ())
        return self.start("server", "busvpn server", argv, ready=SERVER_READY)

    def client(
        self,
        identity: tuple[Path, Path] | None = None,
        *,
        wait: bool = True,
        args: Sequence[str] = (),
        **config: str | int | Sequence[str],
    ) -> Program:
        """`busvpn client` with a certificate and key (default: client1) that `identity` replaces.
        wait=False returns without waiting for "connected", for a client that must be refused."""
        cert, key = identity or self.pki.client("client1")
        values: dict[str, str | int | Sequence[str]] = {
            "server": SERVER_WAN,
            "port": PORT,
            "server_name": "vpn.bus.lab",
            "tun": "tun0",
            "tunnel": "10.10.10.0/24",
            "lan": [LAN_NET],
            "ca": str(self.pki.ca),
            "cert": str(cert),
            "key": str(key),
        }
        values.update(config)
        argv = self._busvpn("client", values, args)
        return self.start("client", "busvpn client", argv, ready=CLIENT_READY if wait else None)

    # -- tools

    def ping(
        self,
        node: str,
        destination: str,
        count: int = 3,
        *,
        size: int = 56,
        interval: float = 0.2,
        wait: float = 1.0,
        pattern: str | None = None,
    ) -> PingResult:
        """ping from a node, and wait for it. `pattern` is up to 16 bytes in hex that fill the
        payload. No answer is a result, not an error."""
        command = ping_command(destination, count, size, interval, wait, pattern)
        done = self.run(node, *command, timeout=count * interval + wait + 15, check=False)
        return parse_ping(done.stdout, f"ping in {node} ({done.returncode}): {done.stderr}")

    def start_ping(
        self, node: str, destination: str, count: int, *, size: int = 56, interval: float = 0.2
    ) -> Program:
        """ping in the background, next to something else. Read it with ping_result()."""
        command = ping_command(destination, count, size, interval, 2.0, None)
        return self.start(node, f"ping -s {size}", command)

    @staticmethod
    def ping_result(program: Program) -> PingResult:
        program.wait_exit(timeout=60)
        text = program.failure_text(f"{program.name} printed no statistics")
        return parse_ping(program.log, text)

    def iperf3_server(self, bind: str = TUNNEL_SERVER) -> Program:
        # --forceflush: into a file, iperf3 holds its output back and "ready" never comes.
        command = ["iperf3", "-s", "-B", bind, "--forceflush"]
        return self.start("server", "iperf3 server", command, ready=r"Server listening")

    def iperf3_client(self, *args: str, seconds: int = 10, server: str = TUNNEL_SERVER) -> Program:
        """Start `iperf3 -c` in the client node and return at once; parse_iperf3() waits for the
        end. It reports every half second, so that a stall shows as an interval without bytes."""
        command = ["iperf3", "-c", server, "-t", str(seconds), "-i", "0.5", "-J", *args]
        return self.start("client", f"iperf3 client {' '.join(args)}", command)

    def capture(self, node: str, interface: str) -> Capture:
        return Capture(self, node, interface, PORT)

    def watch_links(self, node: str) -> LinkWatch:
        return LinkWatch(self, node)

    # -- what the kernel says

    def net_state(self, node: str) -> dict[str, Any]:
        """Links, IPv4 addresses and IPv4 routes of a node, for "exactly as before". IPv6 is left
        out: the programs are IPv4 only (D29), and the kernel's own IPv6 addresses change for a
        second after an interface comes up."""
        queries = {
            "links": ["link"],
            "addresses": ["-4", "addr"],
            "routes": ["-4", "route", "show", "table", "all"],
        }
        return {
            name: json.loads(self.run(node, "ip", "-j", *query).stdout)
            for name, query in queries.items()
        }

    def wait_for_state(
        self, node: str, expected: dict[str, Any], timeout: float = 5.0
    ) -> dict[str, Any]:
        """Wait until net_state() equals `expected` and return the last state seen, so that the
        test compares it and pytest shows what differs. For what the kernel does a moment after a
        process is gone, such as removing its tun0."""
        deadline = time.monotonic() + timeout
        while (state := self.net_state(node)) != expected and time.monotonic() < deadline:
            time.sleep(0.1)
        return state

    @staticmethod
    def describe_changes(before: dict[str, Any], after: dict[str, Any]) -> str:
        """What differs between two net_state() results, one line per link, address or route:
        "+" is new, "-" is gone. For the message of an assertion that they are equal."""
        lines = []
        for kind in before:
            old = {json.dumps(item, sort_keys=True) for item in before[kind]}
            new = {json.dumps(item, sort_keys=True) for item in after[kind]}
            lines += [f"+ {kind}: {item}" for item in sorted(new - old)]
            lines += [f"- {kind}: {item}" for item in sorted(old - new)]
        return "\n".join(lines) or "(no difference)"

    def link_stats(self, node: str, device: str) -> dict[str, Any]:
        """The kernel's counters of one interface: {"rx": {"packets": ...}, "tx": {...}}."""
        shown = json.loads(self.run(node, "ip", "-s", "-j", "link", "show", device).stdout)
        stats: dict[str, Any] = shown[0]["stats64"]
        return stats
