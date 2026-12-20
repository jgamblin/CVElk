"""Liveness file that lets a container health check see whether watch mode is working.

``cvelk watch`` records a deadline by which it expects to report again: a short
one while an update makes progress, and the update interval plus a margin
while it sleeps. ``cvelk healthcheck`` fails when that deadline has passed (the
update stalled or the loop died) or when several updates in a row failed.

The file lives in the temporary directory rather than the data directory, so a
container never reads a heartbeat left in a shared volume by another one.
"""

import json
import tempfile
import time
from collections.abc import Callable
from pathlib import Path

HEARTBEAT_FILENAME = "cvelk-watch-heartbeat.json"

# Longest expected gap between progress reports during an update. The slowest
# steps that report nothing are the first CVE List V5 clone and NVD retries.
STALL_SECONDS = 30 * 60
# Margin on top of the sleep between updates
SLEEP_MARGIN_SECONDS = 5 * 60
# Consecutive failed updates before the container counts as unhealthy
MAX_FAILURES = 3
# Minimum time between writes while an update reports progress
WRITE_EVERY_SECONDS = 30


def default_path() -> Path:
    """Return where watch mode writes its heartbeat."""
    return Path(tempfile.gettempdir()) / HEARTBEAT_FILENAME


class Heartbeat:
    """Writes the watch-mode heartbeat file."""

    def __init__(
        self,
        interval_minutes: int,
        path: Path | None = None,
        now: Callable[[], float] = time.time,
    ) -> None:
        self.path = path or default_path()
        self.interval_seconds = interval_minutes * 60
        self.now = now
        self.failures = 0
        self._last_write = 0.0

    def progress(self) -> None:
        """Record that an update is running and making progress."""
        current = self.now()
        if current - self._last_write >= WRITE_EVERY_SECONDS:
            self._write(current + STALL_SECONDS)

    def started(self) -> None:
        """Record that an update started."""
        self._write(self.now() + STALL_SECONDS)

    def finished(self, ok: bool) -> None:
        """Record the end of an update before sleeping until the next one."""
        self.failures = 0 if ok else self.failures + 1
        self._write(self.now() + self.interval_seconds + SLEEP_MARGIN_SECONDS)

    def _write(self, deadline: float) -> None:
        self._last_write = self.now()
        payload = {"deadline": deadline, "failures": self.failures}
        tmp = self.path.with_suffix(".tmp")
        tmp.write_text(json.dumps(payload))
        tmp.replace(self.path)


def check(path: Path | None = None, now: float | None = None) -> tuple[bool, str]:
    """Return whether watch mode is healthy, with a reason.

    A container without a heartbeat is not running watch mode (or has not
    started it yet), so it counts as healthy.
    """
    path = path or default_path()
    current = time.time() if now is None else now
    try:
        data = json.loads(path.read_text())
        deadline = float(data["deadline"])
        failures = int(data["failures"])
    except FileNotFoundError:
        return True, "watch mode is not running"
    except (OSError, ValueError, KeyError, TypeError) as e:
        return False, f"unreadable heartbeat: {e}"

    if current > deadline:
        overdue = int(current - deadline)
        return False, f"watch mode has not reported for {overdue}s past its deadline"
    if failures >= MAX_FAILURES:
        return False, f"the last {failures} updates failed"
    return True, "watch mode is healthy"
