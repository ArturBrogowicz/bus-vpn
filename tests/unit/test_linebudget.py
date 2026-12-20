"""Unit tests of busvpn.linebudget: the limit on the log lines of strangers. Pure logic, no clock:
every test says what time it is."""

import math

import pytest

from busvpn.linebudget import LineBudget


def test_the_first_lines_of_a_window_are_allowed_and_the_rest_is_counted() -> None:
    budget = LineBudget(limit=3, window=5.0)
    assert [budget.allow(now) for now in (0.0, 0.1, 0.2, 0.3, 0.4)] == [
        True,
        True,
        True,
        False,
        False,
    ]
    assert budget.left_out(now=1.0) == 0  # the window is not over: nothing is reported yet
    assert budget.left_out(now=5.0) == 2  # the window is over: the two that did not fit


def test_the_count_is_reported_once() -> None:
    budget = LineBudget(limit=1, window=5.0)
    for now in (0.0, 0.1, 0.2):
        budget.allow(now)
    assert budget.left_out(now=6.0) == 2
    assert budget.left_out(now=7.0) == 0
    assert budget.report_due() is None


def test_there_is_nothing_to_report_when_everything_fitted() -> None:
    budget = LineBudget(limit=3, window=5.0)
    assert budget.report_due() is None  # before the first line
    assert all(budget.allow(now) for now in (0.0, 1.0, 2.0))
    assert budget.report_due() is None  # a full budget is not an overflow
    assert budget.left_out(now=100.0) == 0


def test_the_count_is_due_at_the_end_of_the_window_that_the_first_line_opened() -> None:
    budget = LineBudget(limit=1, window=5.0)
    budget.allow(10.0)  # opens the window
    assert budget.report_due() is None
    budget.allow(11.0)  # does not fit
    assert budget.report_due() == 15.0  # not 16: the window began with the first line
    assert budget.left_out(now=14.9) == 0
    assert budget.left_out(now=15.0) == 1


def test_a_new_window_begins_with_the_first_line_after_the_old_one_is_over() -> None:
    budget = LineBudget(limit=2, window=5.0)
    assert [budget.allow(now) for now in (0.0, 1.0, 2.0)] == [True, True, False]
    assert budget.allow(5.0)  # the old window ended at 5.0 exactly
    assert budget.allow(5.5)
    assert not budget.allow(6.0)
    assert budget.report_due() == 10.0  # of the new window; the old count is still waiting in it


def test_a_count_that_was_not_collected_before_the_next_window_is_not_lost() -> None:
    budget = LineBudget(limit=1, window=5.0)
    budget.allow(0.0)
    budget.allow(1.0)  # left out
    assert budget.allow(20.0)  # a new window, and nobody has asked for the count
    assert budget.left_out(now=20.0) == 0  # asked too early for the new window
    assert budget.left_out(now=25.0) == 1  # the line of the first window is still counted


def test_after_a_quiet_time_the_next_line_is_allowed_again() -> None:
    budget = LineBudget(limit=1, window=5.0)
    assert budget.allow(0.0)
    assert not budget.allow(1.0)
    assert budget.left_out(now=5.0) == 1
    assert budget.allow(3600.0)  # an hour later


@pytest.mark.parametrize("per_second", [100, 1000])
def test_a_flood_gets_a_few_lines_per_window_and_every_other_line_is_counted(
    per_second: int,
) -> None:
    limit, window, seconds = 10, 5.0, 30
    budget = LineBudget(limit, window)
    allowed = reported = 0
    for step in range(seconds * per_second):
        now = step / per_second
        reported += budget.left_out(now)
        allowed += budget.allow(now)
    reported += budget.left_out(now=seconds + window)  # the flood is over, the clock goes on
    attempts = seconds * per_second
    assert allowed <= limit * math.ceil(seconds / window)  # a few lines, whatever is sent
    assert allowed + reported == attempts  # and nothing disappears without a count
    assert budget.report_due() is None
