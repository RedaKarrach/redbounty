from __future__ import annotations

from collections.abc import Iterator
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest

from reconpilot.store import Store

T0 = datetime(2026, 1, 1, 12, 0, tzinfo=timezone.utc)
SCOPE_JSON = '{"version": 1, "in_scope": ["*.example.com"], "out_of_scope": []}'


class FakeClock:
    """A clock the tests move by hand, so run windows are deterministic."""

    def __init__(self, start: datetime) -> None:
        self.now = start

    def __call__(self) -> datetime:
        return self.now

    def advance(self, **kwargs: float) -> None:
        self.now += timedelta(**kwargs)


@pytest.fixture()
def clock() -> FakeClock:
    return FakeClock(T0)


@pytest.fixture()
def store(tmp_path: Path, clock: FakeClock) -> Iterator[Store]:
    with Store(tmp_path / "rp.db", clock=clock) as opened:
        yield opened
