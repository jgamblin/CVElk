"""On-disk cache of NVD records.

Keeps every NVD record the sync has fetched, so later syncs only need to ask the
NVD API for records modified since the last checkpoint, and CVEs can be enriched
without holding the whole NVD dataset in memory.
"""

import sqlite3
import zlib
from collections.abc import Iterable, Mapping
from pathlib import Path
from types import TracebackType
from typing import Self

from cvelk.models.cve import CVE

# File name of the cache inside the data directory
CACHE_FILENAME = "nvd-cache.sqlite3"

_SCHEMA = """
CREATE TABLE IF NOT EXISTS cves (cve_id TEXT PRIMARY KEY, data BLOB NOT NULL);
CREATE TABLE IF NOT EXISTS meta (key TEXT PRIMARY KEY, value TEXT NOT NULL);
"""


class NVDCache:
    """NVD records keyed by CVE ID, plus sync bookkeeping, in a SQLite file."""

    def __init__(self, path: Path):
        """Open the cache, creating the file and its directory if needed.

        Args:
            path: SQLite database file.
        """
        path.parent.mkdir(parents=True, exist_ok=True)
        self.path = path
        self._db = sqlite3.connect(path)
        self._db.executescript(_SCHEMA)

    def get(self, cve_id: str, /) -> CVE | None:
        """Return the cached NVD record for a CVE, if any."""
        row = self._db.execute("SELECT data FROM cves WHERE cve_id = ?", (cve_id,)).fetchone()
        if row is None:
            return None
        return CVE.model_validate_json(zlib.decompress(row[0]))

    def store(
        self,
        cves: Iterable[CVE],
        meta: Mapping[str, str | None] | None = None,
    ) -> int:
        """Save records and bookkeeping values in one transaction.

        Args:
            cves: Records to insert or replace.
            meta: Bookkeeping values to set; ``None`` removes a key.

        Returns:
            Number of records saved.
        """
        rows = [(cve.cve_id, zlib.compress(cve.model_dump_json().encode())) for cve in cves]
        with self._db:
            self._db.executemany("INSERT OR REPLACE INTO cves VALUES (?, ?)", rows)
            for key, value in (meta or {}).items():
                if value is None:
                    self._db.execute("DELETE FROM meta WHERE key = ?", (key,))
                else:
                    self._db.execute("INSERT OR REPLACE INTO meta VALUES (?, ?)", (key, value))
        return len(rows)

    def get_meta(self, key: str) -> str | None:
        """Return a bookkeeping value."""
        row = self._db.execute("SELECT value FROM meta WHERE key = ?", (key,)).fetchone()
        return str(row[0]) if row else None

    def count(self) -> int:
        """Return the number of cached records."""
        return int(self._db.execute("SELECT COUNT(*) FROM cves").fetchone()[0])

    def close(self) -> None:
        """Close the database."""
        self._db.close()

    def __enter__(self) -> Self:
        return self

    def __exit__(
        self,
        exc_type: type[BaseException] | None,
        exc: BaseException | None,
        tb: TracebackType | None,
    ) -> None:
        self.close()
