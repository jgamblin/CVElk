"""Tests for CLI commands and sync orchestration."""

import json
from datetime import UTC, datetime, timedelta
from typing import ClassVar

import pytest
from typer.testing import CliRunner

from cvelk import cli
from cvelk.models.cve import CVE
from cvelk.sync import NVD_CHECKPOINT_KEY, NVDUpdate, SyncPipeline
from cvelk.utils.nvd_cache import NVDCache
from cvelk.utils.sync_state import SyncState

runner = CliRunner()


@pytest.fixture
def heartbeat_path(tmp_path, monkeypatch):
    """Point the watch-mode heartbeat at a temporary file."""
    path = tmp_path / "heartbeat.json"
    monkeypatch.setattr("cvelk.heartbeat.default_path", lambda: path)
    return path


@pytest.fixture
def recorded_sync(monkeypatch, heartbeat_path):
    """Replace the V5 sync with a recorder and stop watch mode after one update."""
    calls: list[dict] = []

    async def fake_run_sync_v5(settings, **kwargs):
        assert kwargs.pop("heartbeat") is not None
        calls.append(kwargs)

    def stop(_seconds):
        raise KeyboardInterrupt

    monkeypatch.setattr(cli, "_run_sync_v5", fake_run_sync_v5)
    monkeypatch.setattr("time.sleep", stop)
    return calls


def test_watch_defaults_to_incremental_with_nvd(recorded_sync) -> None:
    """By default watch includes NVD and syncs incrementally."""
    result = runner.invoke(cli.app, ["watch", "--interval", "1"])

    assert result.exit_code == 0, result.output
    assert recorded_sync == [
        {
            "skip_nvd": False,
            "skip_epss": False,
            "skip_kev": False,
            "batch_size": 1000,
            "incremental": True,
        }
    ]


def test_watch_skip_nvd_disables_nvd(recorded_sync) -> None:
    """--skip-nvd turns NVD enrichment off and stays incremental."""
    result = runner.invoke(cli.app, ["watch", "--skip-nvd", "--interval", "1"])

    assert result.exit_code == 0, result.output
    assert recorded_sync[0]["skip_nvd"] is True
    assert recorded_sync[0]["incremental"] is True


def test_watch_sleeps_without_countdown_off_terminal(recorded_sync, monkeypatch) -> None:
    """Without a terminal watch sleeps the whole interval instead of redrawing a countdown."""
    sleeps: list[float] = []

    def stop(seconds):
        sleeps.append(seconds)
        raise KeyboardInterrupt

    monkeypatch.setattr("time.sleep", stop)
    result = runner.invoke(cli.app, ["watch", "--interval", "2"])

    assert result.exit_code == 0, result.output
    assert sleeps == [120]
    assert "Next update in:" not in result.output


def test_watch_records_failed_updates_in_heartbeat(monkeypatch, heartbeat_path) -> None:
    """Failed updates are counted in the heartbeat the health check reads."""

    async def failing_sync(settings, **kwargs):
        raise RuntimeError("Elasticsearch is down")

    sleeps: list[float] = []

    def sleep(_seconds):
        sleeps.append(_seconds)
        if len(sleeps) == 3:
            raise KeyboardInterrupt

    monkeypatch.setattr(cli, "_run_sync_v5", failing_sync)
    monkeypatch.setattr("time.sleep", sleep)
    result = runner.invoke(cli.app, ["watch", "--interval", "1"])

    assert result.exit_code == 0, result.output
    assert "Update failed: Elasticsearch is down" in result.output
    assert json.loads(heartbeat_path.read_text())["failures"] == 3
    unhealthy = runner.invoke(cli.app, ["healthcheck"])
    assert unhealthy.exit_code == 1
    assert "last 3 updates failed" in unhealthy.output


def test_healthcheck_passes_without_watch(heartbeat_path) -> None:
    """Containers that are not running watch mode are healthy."""
    result = runner.invoke(cli.app, ["healthcheck"])

    assert result.exit_code == 0, result.output
    assert "not running" in result.output


def test_healthcheck_is_hidden_from_help() -> None:
    """The health check is for the Docker image, not a user-facing command."""
    result = runner.invoke(cli.app, ["--help"])

    assert "healthcheck" not in result.output


def test_log_level_setting_is_honored(monkeypatch) -> None:
    """LOG_LEVEL sets the log level unless --verbose asks for debug output."""
    levels: list[str] = []
    monkeypatch.setattr(cli.logger, "add", lambda _sink, level, **_kwargs: levels.append(level))
    monkeypatch.setenv("LOG_LEVEL", "WARNING")
    cli.get_settings.cache_clear()
    try:
        cli.setup_logging()
        cli.setup_logging(verbose=True)
    finally:
        cli.get_settings.cache_clear()

    assert levels == ["WARNING", "DEBUG"]


class FakeES:
    """Minimal Elasticsearch service for orchestration tests."""

    exists = True
    doc_count = 100
    indexed: ClassVar[list[CVE]] = []

    def __init__(self, settings) -> None:
        self.closed = False
        self.refreshed = False

    def ping(self) -> bool:
        return True

    def ensure_index(self) -> None:
        pass

    def index_exists(self) -> bool:
        return self.exists

    def count(self) -> int:
        return FakeES.doc_count

    def refresh(self) -> None:
        self.refreshed = True

    def bulk_index_cves(self, cves):
        FakeES.indexed.extend(cves)
        return len(cves), 0

    def bulk_delete_cves(self, cve_ids):
        return len(list(cve_ids)), 0

    def close(self) -> None:
        self.closed = True

    def search_cves(self, query, size):
        return [{"cveId": "CVE-2024-0001", "baseScore": None, "description": "Unscored"}]


class FakeV5:
    """V5 repository with one changed record and one removed record."""

    instances: ClassVar[list["FakeV5"]] = []

    def __init__(self, settings) -> None:
        self.state = SyncState(settings.data_dir / "state.json")
        self.commit: str | None = "abc123"
        self.changed_only: bool | None = None
        self.also_ids: set[str] = set()
        self.ids_only: set[str] | None = None
        self.saved = False
        FakeV5.instances.append(self)

    def clone_or_update(self) -> bool:
        return True

    def get_stats(self):
        return {"total_cves": 1}

    def load_sync_commit(self):
        return self.commit

    def removed_cve_ids(self):
        return ["CVE-2020-0001"]

    def iter_cves(self, changed_only=False, also_ids=()):
        self.changed_only = changed_only
        self.also_ids = set(also_ids)
        now = datetime(2024, 1, 1, tzinfo=UTC)
        yield CVE(cve_id="CVE-2024-0001", published=now, last_modified=now, description="x")

    def iter_cves_for_ids(self, cve_ids):
        self.ids_only = set(cve_ids)
        now = datetime(2024, 1, 1, tzinfo=UTC)
        for cve_id in sorted(self.ids_only):
            yield CVE(cve_id=cve_id, published=now, last_modified=now, description="v5")

    def save_sync_commit(self) -> bool:
        self.saved = True
        return True


@pytest.fixture
def fake_services(monkeypatch, mock_settings, tmp_path):
    """Swap in fake services and record which enrichment step ran."""
    mock_settings.data_dir = tmp_path
    FakeV5.instances.clear()
    FakeES.indexed.clear()
    steps: list[str] = []

    async def no_enrichment(*_args):
        return None, None

    monkeypatch.setattr(cli, "ElasticsearchService", FakeES)
    monkeypatch.setattr(cli, "CVEListV5Service", FakeV5)
    monkeypatch.setattr(cli, "_load_enrichment", no_enrichment)
    monkeypatch.setattr(
        SyncPipeline, "refresh_stale_enrichment", lambda self, state: steps.append("refresh") or 0
    )
    monkeypatch.setattr(
        SyncPipeline, "mark_enrichment_current", lambda self, state: steps.append("mark")
    )
    return steps


async def test_incremental_sync_refreshes_enrichment(fake_services, mock_settings) -> None:
    """An incremental run processes changed files and refreshes EPSS/KEV."""
    await cli._run_sync_v5(
        mock_settings,
        skip_nvd=True,
        skip_epss=False,
        skip_kev=False,
        batch_size=10,
        incremental=True,
    )

    v5 = FakeV5.instances[0]
    assert v5.changed_only is True
    assert fake_services == ["refresh"]
    assert v5.saved is True


async def test_incremental_on_empty_index_scans_everything(
    fake_services, mock_settings, monkeypatch
) -> None:
    """After Elasticsearch is reset, a checkpoint from the old index is not trusted."""
    monkeypatch.setattr(FakeES, "doc_count", 0)

    await cli._run_sync_v5(
        mock_settings,
        skip_nvd=True,
        skip_epss=False,
        skip_kev=False,
        batch_size=10,
        incremental=True,
    )

    v5 = FakeV5.instances[0]
    assert v5.changed_only is False
    assert fake_services == ["mark"]
    assert v5.saved is True


async def test_incremental_without_checkpoint_scans_everything(
    fake_services, mock_settings, monkeypatch
) -> None:
    """With no checkpoint the run is a complete scan and records the feed versions."""
    monkeypatch.setattr(FakeV5, "load_sync_commit", lambda self: None)

    await cli._run_sync_v5(
        mock_settings,
        skip_nvd=True,
        skip_epss=False,
        skip_kev=False,
        batch_size=10,
        incremental=True,
    )

    assert FakeV5.instances[0].changed_only is False
    assert fake_services == ["mark"]


@pytest.fixture
def nvd_update(monkeypatch):
    """Make the NVD cache update report the given result."""
    calls: list[NVDCache] = []

    def set_result(update: NVDUpdate) -> list[NVDCache]:
        async def fake_update(_nvd_service, cache, _report, since=None):
            cache.since = since
            cache.checkpoint_seen = cache.get_meta(NVD_CHECKPOINT_KEY)
            calls.append(cache)
            return update

        monkeypatch.setattr(cli, "update_nvd_cache", fake_update)
        return calls

    return set_result


async def test_incremental_sync_reindexes_nvd_changes(
    fake_services, mock_settings, nvd_update
) -> None:
    """CVEs whose NVD record changed are re-indexed along with changed V5 records."""
    calls = nvd_update(NVDUpdate(changed_ids={"CVE-2023-0005"}, fetched=1))

    await cli._run_sync_v5(
        mock_settings,
        skip_nvd=False,
        skip_epss=False,
        skip_kev=False,
        batch_size=10,
        incremental=True,
    )

    v5 = FakeV5.instances[0]
    assert v5.changed_only is True
    assert v5.also_ids == {"CVE-2023-0005"}
    assert calls[0].path == mock_settings.data_dir / "nvd-cache.sqlite3"


async def test_new_nvd_cache_forces_complete_scan(fake_services, mock_settings, nvd_update) -> None:
    """Right after the NVD cache is built every CVE needs NVD data, so nothing is skipped."""
    nvd_update(NVDUpdate(changed_ids=None, fetched=3))

    await cli._run_sync_v5(
        mock_settings,
        skip_nvd=False,
        skip_epss=False,
        skip_kev=False,
        batch_size=10,
        incremental=True,
    )

    assert FakeV5.instances[0].changed_only is False
    assert fake_services == ["mark"]


def test_search_shows_unscored_cves(monkeypatch) -> None:
    """CVEs without a CVSS score display N/A instead of failing to format."""
    monkeypatch.setattr(cli, "ElasticsearchService", FakeES)

    result = runner.invoke(cli.app, ["search", "unscored"])

    assert result.exit_code == 0, result.output
    assert "CVE-2024-0001" in result.output
    assert "N/A" in result.output


def test_setup_requires_dashboard_file(monkeypatch, tmp_path) -> None:
    """Setup fails clearly when the dashboard file does not exist."""

    class FakeKibana:
        def __init__(self, settings) -> None:
            pass

        async def ping(self) -> bool:
            return True

    monkeypatch.setattr(cli, "KibanaService", FakeKibana)

    result = runner.invoke(cli.app, ["setup", "--dashboard", str(tmp_path / "missing.ndjson")])

    assert result.exit_code == 1
    assert "Dashboard file not found" in result.output


def test_stats_explains_missing_index(monkeypatch) -> None:
    """Stats before the first sync explains what to do instead of showing a 404."""
    monkeypatch.setattr(FakeES, "exists", False)
    monkeypatch.setattr(cli, "ElasticsearchService", FakeES)

    result = runner.invoke(cli.app, ["stats"])

    assert result.exit_code == 1
    assert "does not exist yet" in result.output


async def test_sync_nvd_rebuilds_changed_cves_from_v5(
    fake_services, mock_settings, nvd_update
) -> None:
    """sync-nvd re-indexes only CVEs whose NVD record changed, built from their V5 record."""
    nvd_record = CVE(
        cve_id="CVE-2023-0005",
        published=datetime(2023, 1, 1, tzinfo=UTC),
        last_modified=datetime(2023, 1, 1, tzinfo=UTC),
        description="nvd",
        vuln_status="Analyzed",
    )
    with NVDCache(mock_settings.data_dir / "nvd-cache.sqlite3") as cache:
        cache.store([nvd_record])
    calls = nvd_update(NVDUpdate(changed_ids={"CVE-2023-0005"}, fetched=1))

    await cli._run_sync_nvd(mock_settings, days=None, full=False, skip_epss=True, skip_kev=True)

    v5 = FakeV5.instances[0]
    assert v5.ids_only == {"CVE-2023-0005"}
    assert v5.changed_only is None  # never scanned the whole repository
    assert v5.saved is False  # V5 changes are left for the next sync or watch update
    assert calls[0].since is None
    [doc] = FakeES.indexed
    assert doc.description == "v5"
    assert doc.vuln_status == "Analyzed"


async def test_sync_nvd_days_widens_the_fetch(fake_services, mock_settings, nvd_update) -> None:
    """--days asks the cache update for changes from that far back."""
    calls = nvd_update(NVDUpdate(changed_ids=set()))
    before = datetime.now(UTC)

    await cli._run_sync_nvd(mock_settings, days=30, full=False, skip_epss=True, skip_kev=True)

    since = calls[0].since
    assert since is not None
    assert before - timedelta(days=30) <= since <= datetime.now(UTC) - timedelta(days=30)


async def test_sync_nvd_full_rebuilds_cache_and_index(
    fake_services, mock_settings, nvd_update
) -> None:
    """--full clears the checkpoint first, then re-indexes every CVE."""
    with NVDCache(mock_settings.data_dir / "nvd-cache.sqlite3") as cache:
        cache.store([], {NVD_CHECKPOINT_KEY: "2026-12-01T00:00:00+00:00"})
    calls = nvd_update(NVDUpdate(changed_ids=None, fetched=3))

    await cli._run_sync_nvd(mock_settings, days=None, full=True, skip_epss=True, skip_kev=True)

    assert calls[0].checkpoint_seen is None
    v5 = FakeV5.instances[0]
    assert v5.changed_only is False
    assert v5.ids_only is None


def test_search_shows_ssvc_exploitation(monkeypatch) -> None:
    """Search results show CISA's SSVC exploitation status."""
    monkeypatch.setattr(cli, "ElasticsearchService", FakeES)
    monkeypatch.setattr(
        FakeES,
        "search_cves",
        lambda self, query, size: [
            {
                "cveId": "CVE-2024-0001",
                "baseScore": 9.8,
                "baseSeverity": "CRITICAL",
                "ssvcExploitation": "active",
                "description": "Exploited",
            }
        ],
    )

    result = runner.invoke(cli.app, ["search", "exploited"])

    assert result.exit_code == 0, result.output
    assert "active" in result.output


async def test_sync_nvd_on_empty_index_loads_everything(
    fake_services, mock_settings, nvd_update, monkeypatch
) -> None:
    """On an empty index sync-nvd indexes every CVE, not just the NVD changes."""
    monkeypatch.setattr(FakeES, "doc_count", 0)
    nvd_update(NVDUpdate(changed_ids={"CVE-2023-0005"}, fetched=1))

    await cli._run_sync_nvd(mock_settings, days=None, full=False, skip_epss=True, skip_kev=True)

    v5 = FakeV5.instances[0]
    assert v5.changed_only is False
    assert v5.ids_only is None


def test_progress_has_no_spinner_off_terminal() -> None:
    """Container logs get the final message without a spinner glyph in front."""
    progress = cli._progress()

    assert not cli.console.is_terminal
    assert [type(column).__name__ for column in progress.columns] == ["TextColumn"]
