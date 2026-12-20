"""A loop that is frozen for a while, the way SIGSTOP or a closed laptop freezes a program.

While a program is frozen its peer goes on: frames pile up in the socket, and the clock moves
on. When the program continues, it has to judge a session in which "nothing happened for a
minute" although the peer's keepalives are waiting. A test cannot send SIGSTOP to its own thread,
and it must not wait a minute either. The Freezer does the two things that matter:

* the loop (Client or Server) stops at the start of its next step, so it reads nothing;
* the clock that the module sees jumps forward by the time that the program was "away".

The loop sees nothing of it, which is the point: the code under test runs as it would after a
real freeze.
"""

import threading
import time
from types import SimpleNamespace

import pytest

TIMEOUT = 5  # seconds; a test that waits longer for the loop has found a failure


class Freezer:
    """Install it before the loop starts. freeze() returns when the loop has stopped."""

    def __init__(self, monkeypatch: pytest.MonkeyPatch, loop_class: type, module: object) -> None:
        self._offset = 0.0
        self._requested = threading.Event()
        self._frozen = threading.Event()
        self._thawed = threading.Event()
        real_step = loop_class._step
        freezer = self

        def step(loop: object) -> None:
            if freezer._requested.is_set():
                freezer._requested.clear()
                freezer._frozen.set()
                freezer._thawed.wait(TIMEOUT)
            real_step(loop)

        monkeypatch.setattr(loop_class, "_step", step)
        # The loop modules use time.monotonic() and, for the pause between attempts, time.sleep().
        # Only they see the jump; sleep is the real one.
        monkeypatch.setattr(
            module, "time", SimpleNamespace(monotonic=self.monotonic, sleep=time.sleep)
        )

    def monotonic(self) -> float:
        return time.monotonic() + self._offset

    def freeze(self) -> None:
        """Stop the loop at the start of its next step. It has not read anything since."""
        self._thawed.clear()
        self._frozen.clear()
        self._requested.set()
        assert self._frozen.wait(TIMEOUT), "the loop did not reach its next step"

    def thaw(self, away: float) -> None:
        """Let the loop go on, `away` seconds later than when it stopped."""
        self._offset += away
        self._thawed.set()
