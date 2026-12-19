"""Tests for the on-disk NVD cache."""

from pathlib import Path

from cvelk.models.cve import CVE
from cvelk.utils.nvd_cache import NVDCache


def test_round_trip(sample_cve: CVE, tmp_path: Path) -> None:
    """Stored records come back equal, and survive reopening the file."""
    path = tmp_path / "nested" / "nvd.sqlite3"
    with NVDCache(path) as cache:
        assert cache.store([sample_cve]) == 1
        assert cache.get(sample_cve.cve_id) == sample_cve
        assert cache.get("CVE-1999-0001") is None

    with NVDCache(path) as cache:
        assert cache.count() == 1
        assert cache.get(sample_cve.cve_id) == sample_cve


def test_store_replaces_records(sample_cve: CVE, tmp_path: Path) -> None:
    """A newer record for the same CVE replaces the old one."""
    updated = sample_cve.model_copy(update={"vuln_status": "Modified"})
    with NVDCache(tmp_path / "nvd.sqlite3") as cache:
        cache.store([sample_cve])
        cache.store([updated])

        assert cache.count() == 1
        cached = cache.get(sample_cve.cve_id)
        assert cached is not None
        assert cached.vuln_status == "Modified"


def test_meta_values(tmp_path: Path) -> None:
    """Bookkeeping values can be set, replaced and removed."""
    with NVDCache(tmp_path / "nvd.sqlite3") as cache:
        cache.store([], {"a": "1", "b": "2"})
        cache.store([], {"a": "3", "b": None})

        assert cache.get_meta("a") == "3"
        assert cache.get_meta("b") is None
