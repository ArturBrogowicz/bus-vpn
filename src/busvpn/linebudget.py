"""A limit on the log lines that somebody without a login can make the server write.

Pure logic: no clock, no I/O. The caller passes in the time (as session.Heartbeat does) and does
the logging.

Why: one refused connection writes one line, and a program on the network can open hundreds of
them per second. That would be hundreds of megabytes of log per hour, and the line that matters
(a real client refused, a session that started) would be somewhere in it. The budget lets the
first lines of every window through, so that a handful of refusals are all written in full, and
counts the rest. When the window is over the caller writes the count once, so the log says that
lines are missing and how many.
"""


class LineBudget:
    """`limit` lines per window of `window` seconds; the lines beyond that are counted.

    A window begins with the first line after a quiet time and lasts `window` seconds, so the
    log of a flood grows by about limit + 1 lines per window, whatever is sent. The budget does
    not know which line is the important one: while a flood goes on, a real refusal may be among
    the lines that were left out. Only the count tells that something happened.
    """

    def __init__(self, limit: int, window: float) -> None:
        self._limit = limit
        self._window = window
        self._opened = 0.0  # when the first line of this window came
        self._written = 0  # lines of this window that were let through
        self._left_out = 0  # lines not let through, not reported yet

    def allow(self, now: float) -> bool:
        """May one more line be written? If not, it is counted as left out."""
        if self._written == 0 or now >= self._opened + self._window:
            self._opened, self._written = now, 0  # a new window begins with this line
        if self._written < self._limit:
            self._written += 1
            return True
        self._left_out += 1
        return False

    def report_due(self) -> float | None:
        """The time (same clock as `now`) at which left_out() starts to answer, or None when
        no line was left out. The caller must not sleep past it, so that the count is written
        also when the flood has ended and no further line comes."""
        return self._opened + self._window if self._left_out else None

    def left_out(self, now: float) -> int:
        """The number of lines that were left out in a window that is over, once. 0 otherwise."""
        due = self.report_due()
        if due is None or now < due:
            return 0
        count, self._left_out = self._left_out, 0
        return count
