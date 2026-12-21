"""Fixtures of the integration tests: the lab lock, a fresh lab per test, and the failure report.

Why one lab per test and not per module: `up`, `check` and `down` take about one second together,
and everything that a test does inside the lab (tun0, routes, sysctl, tc, nftables, processes,
neighbour tables) disappears with its namespaces. Tests cannot influence each other, and the
tests that cut the WAN or break the server later (T14, T15) need no cleanup code. A shared lab
would save a few seconds in a suite that spends tens of seconds in iperf3 and ping.
"""

from __future__ import annotations

import fcntl
import os
import signal
import time
from collections.abc import Generator, Iterator
from types import FrameType

import pytest
from conftest import Pki

from .harness import LOCK_FILE, Lab, Tunnel, remove_lab, tail

LAB_KEY = pytest.StashKey[Lab]()

# How long a second run waits for the first. Longer than the suite, so that waiting is normal and
# a hung run is still reported.
LOCK_WAIT = 600.0


def _raise_interrupt(signum: int, frame: FrameType | None) -> None:
    raise KeyboardInterrupt


@pytest.fixture(scope="session")
def lab_lock() -> Iterator[None]:
    """The lock on lab/.lock for the whole run, and a clean start and end.

    Names and addresses of the lab are global to the VM, so only one run may use it. The lock
    belongs to this process: when pytest dies in any way, the system releases it. A lab found
    after the lock was taken is left over from a killed run and is removed.
    """
    fd = os.open(LOCK_FILE, os.O_RDONLY | os.O_CREAT, 0o644)  # not inherited by child processes
    # Ctrl+C is already a KeyboardInterrupt, after which pytest still runs the fixture teardown.
    # `kill`, `timeout` and a closed terminal should end the same way.
    old = {
        number: signal.signal(number, _raise_interrupt)
        for number in (signal.SIGTERM, signal.SIGHUP)
    }
    try:
        deadline = time.monotonic() + LOCK_WAIT
        while True:
            try:
                fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                break
            except BlockingIOError:
                # Not yet the owner of the lab: it belongs to the run that holds the lock, so
                # failing here must not remove it.
                if time.monotonic() >= deadline:
                    pytest.fail(
                        f"another run has held {LOCK_FILE} for {LOCK_WAIT:g} s", pytrace=False
                    )
                time.sleep(0.5)
        try:
            remove_lab()
            yield
        finally:
            remove_lab()
    finally:
        for number, handler in old.items():
            signal.signal(number, handler)
        os.close(fd)


@pytest.fixture
def lab(
    lab_lock: None,
    pki: Pki,
    tmp_path_factory: pytest.TempPathFactory,
    request: pytest.FixtureRequest,
) -> Iterator[Lab]:
    """A new lab for this test: built, checked, and removed afterwards, also if the test fails."""
    lab = Lab(tmp_path_factory.mktemp("lab"), pki)
    request.node.stash[LAB_KEY] = lab
    try:
        lab.up()
        yield lab
    finally:
        lab.teardown()


@pytest.fixture
def lab_copy(lab: Lab, pki_copy: Pki) -> Lab:
    """The lab of this test, working with a writable copy of the PKI (lab.pki): for a test that
    revokes a client, replaces or deletes the CRL, or issues a certificate of its own."""
    lab.pki = pki_copy
    return lab


@pytest.fixture
def tunnel(lab: Lab) -> Tunnel:
    """Server and client, started and connected, for tests that are not about the start."""
    server = lab.server()
    return Tunnel(server, lab.client())


@pytest.hookimpl(wrapper=True)
def pytest_runtest_makereport(
    item: pytest.Item, call: pytest.CallInfo[None]
) -> Generator[None, pytest.TestReport, pytest.TestReport]:
    """A failing test shows the logs of every program that it started."""
    report = yield
    lab = item.stash.get(LAB_KEY, None)
    if report.failed and lab is not None:
        for program in lab.programs:
            text = tail(program.log, 60) if program.log.strip() else "(no output)"
            exit_code = "still running" if program.alive else f"exit code {program.returncode}"
            report.sections.append((f"{program.name}, {exit_code}", f"{program.log_path}\n{text}"))
    return report
