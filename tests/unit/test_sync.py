"""Tests for the shared sync pipeline."""

from datetime import UTC, datetime

import pytest

from cvelk.models.cve import CVE, Weakness
from cvelk.models.kev import KEVCatalog
from cvelk.services import EPSSService, KEVService
from cvelk.services.nvd_service import NVDPage
from cvelk.sync import (
    EPSS_STATE_KEY,
    KEV_STATE_KEY,
    NVD_CHECKPOINT_KEY,
    NVD_CHECKPOINT_OVERLAP,
    NVD_FULL_NEXT_INDEX_KEY,
    NVD_FULL_STARTED_KEY,
    NVDUpdate,
    SyncPipeline,
    merge_nvd_data,
    reset_nvd_cache,
    update_nvd_cache,
)
from cvelk.utils.http_client import HTTPClientError
from cvelk.utils.nvd_cache import NVDCache
from cvelk.utils.sync_state import SyncState


class FakeES:
    """Records the bulk calls the pipeline makes."""

    def __init__(self) -> None:
        self.indexed: list[list[str]] = []
        self.deleted: list[list[str]] = []
        self.updates: list[tuple[str, dict]] = []
        self.kev_kept: set[str] | None = None
        self.update_errors = 0

    def bulk_index_cves(self, cves):
        self.indexed.append([cve.cve_id for cve in cves])
        return len(cves), 0

    def bulk_delete_cves(self, cve_ids):
        ids = list(cve_ids)
        self.deleted.append(ids)
        return len(ids), 0

    def bulk_update_cves(self, updates):
        batch = list(updates)
        self.updates.extend(batch)
        return len(batch), self.update_errors

    def clear_kev_except(self, kev_ids):
        self.kev_kept = set(kev_ids)
        return 0


def make_cve(cve_id: str, status: str = "Published") -> CVE:
    """Create a minimal CVE."""
    now = datetime(2024, 1, 1, tzinfo=UTC)
    return CVE(
        cve_id=cve_id,
        published=now,
        last_modified=now,
        vuln_status=status,
        description="test",
    )


@pytest.fixture
def epss_service(mock_settings, sample_epss_csv):
    """EPSS service loaded with the sample feed (score date 2024-01-15)."""
    service = EPSSService(mock_settings)
    service._data = service._parse_csv(sample_epss_csv)
    return service


@pytest.fixture
def kev_service(mock_settings, sample_kev_response):
    """KEV service loaded with the sample catalog."""
    service = KEVService(mock_settings)
    service._catalog = KEVCatalog.from_api(sample_kev_response)
    return service


@pytest.fixture
def state(tmp_path):
    """Empty sync state."""
    return SyncState(tmp_path / "state.json")


async def test_run_indexes_in_batches_and_deletes_rejected() -> None:
    """Published CVEs are indexed in batches; rejected and removed CVEs are deleted."""
    es = FakeES()
    pipeline = SyncPipeline(es, batch_size=2)
    cves = [
        make_cve("CVE-2024-0001"),
        make_cve("CVE-2024-0002", status="REJECTED"),
        make_cve("CVE-2024-0003"),
        make_cve("CVE-2024-0004"),
    ]

    result = await pipeline.run(cves, removed_ids=["CVE-2020-0001"])

    assert es.indexed == [["CVE-2024-0001", "CVE-2024-0003"], ["CVE-2024-0004"]]
    assert es.deleted == [["CVE-2020-0001", "CVE-2024-0002"]]
    assert (result.processed, result.indexed, result.deleted, result.errors) == (4, 3, 2, 0)


async def test_run_accepts_async_sources() -> None:
    """NVD sources are async generators."""

    async def source():
        yield make_cve("CVE-2024-0001")
        yield make_cve("CVE-2024-0002", status="Rejected")

    es = FakeES()
    result = await SyncPipeline(es).run(source())

    assert es.indexed == [["CVE-2024-0001"]]
    assert es.deleted == [["CVE-2024-0002"]]
    assert result.processed == 2


async def test_run_enriches_cves(epss_service, kev_service) -> None:
    """EPSS, KEV and NVD data are applied before indexing."""
    cve = make_cve("CVE-2024-12345")
    nvd = make_cve("CVE-2024-12345", status="Analyzed")
    nvd.weaknesses = [Weakness(cwe_id="CWE-79")]
    pipeline = SyncPipeline(
        FakeES(),
        epss_service=epss_service,
        kev_service=kev_service,
        nvd_cache={nvd.cve_id: nvd},
    )

    await pipeline.run([cve])

    assert cve.epss_score == pytest.approx(95.432)
    assert cve.is_kev is True
    assert cve.vuln_status == "Analyzed"
    assert cve.primary_cwe == "CWE-79"


def test_merge_nvd_data_keeps_v5_values_and_dedupes() -> None:
    """NVD fills gaps without duplicating CWEs or references."""
    v5 = make_cve("CVE-2024-0001")
    v5.weaknesses = [Weakness(cwe_id="CWE-79")]
    nvd = make_cve("CVE-2024-0001", status="Published")
    nvd.weaknesses = [Weakness(cwe_id="CWE-79"), Weakness(cwe_id="CWE-20")]

    merge_nvd_data(v5, nvd)

    assert [w.cwe_id for w in v5.weaknesses] == ["CWE-79", "CWE-20"]
    assert v5.vuln_status == "Published"


def test_refresh_updates_all_indexed_cves_once_per_release(
    epss_service, kev_service, state
) -> None:
    """A new feed release is written to every CVE, then skipped until the next release."""
    es = FakeES()
    pipeline = SyncPipeline(es, epss_service=epss_service, kev_service=kev_service)

    updated = pipeline.refresh_stale_enrichment(state)

    epss_ids = {cve_id for cve_id, fields in es.updates if "epssScore" in fields}
    kev_ids = {cve_id for cve_id, fields in es.updates if fields.get("isKev")}
    assert epss_ids == {"CVE-2024-12345", "CVE-2024-12346", "CVE-2024-12347"}
    assert kev_ids == {"CVE-2024-12345", "CVE-2024-12346"}
    assert es.kev_kept == kev_ids
    assert updated == 5
    assert state.get(EPSS_STATE_KEY) == "2024-01-15"
    assert state.get(KEV_STATE_KEY) == "2024.01.15:2"

    es.updates.clear()
    assert pipeline.refresh_stale_enrichment(state) == 0
    assert es.updates == []


def test_refresh_retries_after_errors(epss_service, state) -> None:
    """The release is not recorded if any update failed."""
    es = FakeES()
    es.update_errors = 1

    SyncPipeline(es, epss_service=epss_service).refresh_stale_enrichment(state)

    assert state.get(EPSS_STATE_KEY) is None


def test_mark_enrichment_current_skips_next_refresh(epss_service, kev_service, state) -> None:
    """After a complete scan the loaded feed versions are recorded as applied."""
    es = FakeES()
    pipeline = SyncPipeline(es, epss_service=epss_service, kev_service=kev_service)

    pipeline.mark_enrichment_current(state)

    assert pipeline.refresh_stale_enrichment(state) == 0
    assert es.updates == []


def test_refresh_without_feeds_is_noop(state) -> None:
    """Skipped feeds are never refreshed or recorded."""
    assert SyncPipeline(FakeES()).refresh_stale_enrichment(state) == 0
    assert state.get(EPSS_STATE_KEY) is None


class FakeNVD:
    """NVD service serving fixed pages, optionally failing after some of them."""

    def __init__(self, pages: list[list[str]], fail_after: int | None = None) -> None:
        self.pages = pages
        self.fail_after = fail_after
        self.start_index: int | None = None
        self.modified_range: tuple[datetime, datetime] | None = None

    async def _serve(self, start: int = 0):
        next_index = start
        total = start + sum(len(page) for page in self.pages)
        for number, ids in enumerate(self.pages):
            if self.fail_after is not None and number >= self.fail_after:
                raise HTTPClientError("HTTP 503", 503)
            next_index += len(ids)
            yield NVDPage([make_cve(cve_id) for cve_id in ids], next_index, total)

    def fetch_pages(self, *, start_index: int = 0):
        self.start_index = start_index
        return self._serve(start_index)

    def fetch_modified(self, since: datetime, until: datetime):
        self.modified_range = (since, until)
        return self._serve()


NOW = datetime(2026, 12, 1, 12, 0, tzinfo=UTC)


@pytest.fixture
def nvd_cache(tmp_path):
    """An empty NVD cache."""
    with NVDCache(tmp_path / "nvd.sqlite3") as cache:
        yield cache


async def test_first_nvd_update_downloads_everything(nvd_cache) -> None:
    """The first run fills the cache and sets the checkpoint to when it started."""
    nvd = FakeNVD([["CVE-2024-0001", "CVE-2024-0002"], ["CVE-2024-0003"]])

    update = await update_nvd_cache(nvd, nvd_cache, now=NOW)

    assert update == NVDUpdate(changed_ids=None, fetched=3, complete=True)
    assert nvd.start_index == 0
    assert nvd_cache.count() == 3
    assert nvd_cache.get_meta(NVD_CHECKPOINT_KEY) == NOW.isoformat()
    assert nvd_cache.get_meta(NVD_FULL_NEXT_INDEX_KEY) is None


async def test_interrupted_download_resumes(nvd_cache) -> None:
    """A failed first download keeps its progress, and the next run picks up from there."""
    first_try = datetime(2026, 11, 30, tzinfo=UTC)
    nvd = FakeNVD([["CVE-2024-0001", "CVE-2024-0002"], ["CVE-2024-0003"]], fail_after=1)

    update = await update_nvd_cache(nvd, nvd_cache, now=first_try)

    assert update == NVDUpdate(changed_ids=set(), fetched=2, complete=False)
    assert nvd_cache.get_meta(NVD_CHECKPOINT_KEY) is None
    assert nvd_cache.get_meta(NVD_FULL_NEXT_INDEX_KEY) == "2"

    nvd = FakeNVD([["CVE-2024-0003"]])
    update = await update_nvd_cache(nvd, nvd_cache, now=NOW)

    assert nvd.start_index == 2
    assert update == NVDUpdate(changed_ids=None, fetched=1, complete=True)
    assert nvd_cache.count() == 3
    # Changes made since the first attempt started are fetched next time
    assert nvd_cache.get_meta(NVD_CHECKPOINT_KEY) == first_try.isoformat()


async def test_incremental_nvd_update(nvd_cache) -> None:
    """Later runs fetch changes since the checkpoint, with some overlap."""
    checkpoint = datetime(2026, 11, 1, tzinfo=UTC)
    nvd_cache.store([], {NVD_CHECKPOINT_KEY: checkpoint.isoformat()})
    nvd = FakeNVD([["CVE-2024-0001"], ["CVE-2024-0002"]])

    update = await update_nvd_cache(nvd, nvd_cache, now=NOW)

    assert nvd.modified_range == (checkpoint - NVD_CHECKPOINT_OVERLAP, NOW)
    assert update == NVDUpdate(
        changed_ids={"CVE-2024-0001", "CVE-2024-0002"}, fetched=2, complete=True
    )
    assert nvd_cache.get_meta(NVD_CHECKPOINT_KEY) == NOW.isoformat()


@pytest.mark.parametrize(
    ("since", "expected_start"),
    [
        (datetime(2026, 10, 1, tzinfo=UTC), datetime(2026, 10, 1, tzinfo=UTC)),
        (datetime(2026, 11, 20, tzinfo=UTC), datetime(2026, 11, 1, tzinfo=UTC)),
    ],
    ids=["earlier-than-checkpoint", "later-than-checkpoint"],
)
async def test_incremental_update_since(nvd_cache, since, expected_start) -> None:
    """``since`` widens the fetch to older changes but never skips ones after the checkpoint."""
    checkpoint = datetime(2026, 11, 1, 1, tzinfo=UTC)
    nvd_cache.store([], {NVD_CHECKPOINT_KEY: checkpoint.isoformat()})
    nvd = FakeNVD([["CVE-2024-0001"]])

    await update_nvd_cache(nvd, nvd_cache, now=NOW, since=since)

    assert nvd.modified_range == (expected_start, NOW)


async def test_reset_cache_downloads_everything_again(nvd_cache) -> None:
    """After a reset the next update is a fresh full download, even mid-download."""
    nvd_cache.store(
        [make_cve("CVE-2024-0001")],
        {
            NVD_CHECKPOINT_KEY: NOW.isoformat(),
            NVD_FULL_STARTED_KEY: NOW.isoformat(),
            NVD_FULL_NEXT_INDEX_KEY: "2000",
        },
    )

    reset_nvd_cache(nvd_cache)
    nvd = FakeNVD([["CVE-2024-0001", "CVE-2024-0002"]])
    update = await update_nvd_cache(nvd, nvd_cache, now=NOW)

    assert nvd.start_index == 0
    assert update.changed_ids is None
    assert nvd_cache.count() == 2


async def test_failed_incremental_update_keeps_checkpoint(nvd_cache) -> None:
    """Records saved before a failure are reported; the checkpoint stays for a retry."""
    checkpoint = datetime(2026, 11, 1, tzinfo=UTC).isoformat()
    nvd_cache.store([], {NVD_CHECKPOINT_KEY: checkpoint})
    nvd = FakeNVD([["CVE-2024-0001"], ["CVE-2024-0002"]], fail_after=1)

    update = await update_nvd_cache(nvd, nvd_cache, now=NOW)

    assert update == NVDUpdate(changed_ids={"CVE-2024-0001"}, fetched=1, complete=False)
    assert nvd_cache.get_meta(NVD_CHECKPOINT_KEY) == checkpoint


async def test_pipeline_merges_from_nvd_cache(nvd_cache) -> None:
    """The pipeline reads NVD records from the on-disk cache."""
    nvd_record = make_cve("CVE-2024-0001", status="Analyzed")
    nvd_record.weaknesses = [Weakness(cwe_id="CWE-79")]
    nvd_cache.store([nvd_record])
    es = FakeES()
    cve = make_cve("CVE-2024-0001")
    other = make_cve("CVE-2024-0002")

    await SyncPipeline(es, nvd_cache=nvd_cache).run([cve, other])

    assert cve.vuln_status == "Analyzed"
    assert [w.cwe_id for w in cve.weaknesses] == ["CWE-79"]
    assert other.weaknesses == []
