"""Request deadlines and cooperative checkpoints shared across local adapters."""

import os
import re
import time
from collections.abc import Generator
from contextlib import contextmanager
from contextvars import ContextVar

from .limits import DomainError


class Interrupted(DomainError):
    code = "cancelled"
    recovery = "Check the last committed generation before retrying."


class DeadlineExceeded(Interrupted):
    code = "deadline_exceeded"


class RequestBudget:
    def __init__(self, seconds: float, identifier: str | None = None):
        if identifier is None:
            identifier = os.urandom(16).hex()
        if not re.fullmatch("[0-9a-f]{32}", identifier) or not 0 < seconds <= 120:
            raise ValueError("Invalid request ID or deadline")
        self.identifier = identifier
        self.started = time.monotonic()
        self.counts: dict[str, int] = {}
        self.deadline = self.started + seconds
        self.cancelled = False
        self.committed: str | None = None

    def check(self) -> None:
        if self.committed is not None:
            return
        if self.cancelled:
            raise Interrupted("Cancelled")
        if time.monotonic() >= self.deadline:
            raise DeadlineExceeded("Deadline expired")


_request_budget: ContextVar[RequestBudget | None] = ContextVar("hrt_request", default=None)


def current_budget() -> RequestBudget | None:
    return _request_budget.get()


_event_counts: ContextVar[dict[str, int] | None] = ContextVar("hrt_event_counts", default=None)


@contextmanager
def counter_scope(counts: dict[str, int]) -> Generator[None, None, None]:
    """Collect counters without imposing a deadline or registering a publication ID."""
    token = _event_counts.set(counts)
    try:
        yield
    finally:
        _event_counts.reset(token)


def count_event(name: str) -> None:
    budget = current_budget()
    counts = budget.counts if budget is not None else _event_counts.get()
    if counts is not None:
        counts[name] = counts.get(name, 0) + 1


def checkpoint() -> None:
    budget = current_budget()
    if budget is not None:
        budget.check()


@contextmanager
def operation_scope(budget: RequestBudget) -> Generator[None, None, None]:
    token = _request_budget.set(budget)
    try:
        budget.check()
        yield
    finally:
        _request_budget.reset(token)
