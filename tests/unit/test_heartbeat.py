"""Tests for the watch-mode heartbeat and health check."""

import json

from cvelk.heartbeat import (
    MAX_FAILURES,
    SLEEP_MARGIN_SECONDS,
    STALL_SECONDS,
    WRITE_EVERY_SECONDS,
    Heartbeat,
    check,
)


class Clock:
    """Controllable time source."""

    def __init__(self, start: float = 1_000_000.0) -> None:
        self.time = start

    def __call__(self) -> float:
        return self.time


def make(tmp_path, interval: int = 15) -> tuple[Heartbeat, Clock]:
    clock = Clock()
    return Heartbeat(interval, path=tmp_path / "hb.json", now=clock), clock


def deadline(heartbeat: Heartbeat) -> float:
    return json.loads(heartbeat.path.read_text())["deadline"]


def test_no_heartbeat_is_healthy(tmp_path) -> None:
    """Containers that never ran watch mode pass the check."""
    healthy, reason = check(tmp_path / "missing.json")

    assert healthy
    assert "not running" in reason


def test_running_update_is_healthy_until_it_stalls(tmp_path) -> None:
    """An update that stops reporting turns unhealthy after the stall allowance."""
    heartbeat, clock = make(tmp_path)
    heartbeat.started()

    assert check(heartbeat.path, now=clock.time + STALL_SECONDS - 1)[0]
    healthy, reason = check(heartbeat.path, now=clock.time + STALL_SECONDS + 1)
    assert not healthy
    assert "has not reported" in reason


def test_progress_extends_the_deadline(tmp_path) -> None:
    """Progress reports during a long update keep it healthy."""
    heartbeat, clock = make(tmp_path)
    heartbeat.started()
    clock.time += STALL_SECONDS - 60
    heartbeat.progress()

    assert deadline(heartbeat) == clock.time + STALL_SECONDS
    assert check(heartbeat.path, now=clock.time + STALL_SECONDS - 1)[0]


def test_progress_writes_are_throttled(tmp_path) -> None:
    """Frequent progress reports do not rewrite the file every time."""
    heartbeat, clock = make(tmp_path)
    heartbeat.started()
    first = deadline(heartbeat)

    clock.time += WRITE_EVERY_SECONDS - 1
    heartbeat.progress()
    assert deadline(heartbeat) == first

    clock.time += 1
    heartbeat.progress()
    assert deadline(heartbeat) > first


def test_sleep_between_updates_is_healthy(tmp_path) -> None:
    """After an update the deadline covers the interval plus a margin."""
    heartbeat, clock = make(tmp_path, interval=15)
    heartbeat.started()
    heartbeat.finished(ok=True)

    assert deadline(heartbeat) == clock.time + 15 * 60 + SLEEP_MARGIN_SECONDS
    assert check(heartbeat.path, now=clock.time + 15 * 60)[0]
    assert not check(heartbeat.path, now=clock.time + 15 * 60 + SLEEP_MARGIN_SECONDS + 1)[0]


def test_repeated_failures_are_unhealthy(tmp_path) -> None:
    """Several failed updates in a row fail the check; a success resets it."""
    heartbeat, clock = make(tmp_path)
    for _ in range(MAX_FAILURES - 1):
        heartbeat.finished(ok=False)
    assert check(heartbeat.path, now=clock.time)[0]

    heartbeat.finished(ok=False)
    healthy, reason = check(heartbeat.path, now=clock.time)
    assert not healthy
    assert f"last {MAX_FAILURES} updates failed" in reason

    heartbeat.finished(ok=True)
    assert check(heartbeat.path, now=clock.time)[0]


def test_unreadable_heartbeat_is_unhealthy(tmp_path) -> None:
    """A corrupt heartbeat file fails the check instead of crashing it."""
    path = tmp_path / "hb.json"
    path.write_text("{not json")

    healthy, reason = check(path)

    assert not healthy
    assert "unreadable" in reason
