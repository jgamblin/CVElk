"""Tests for CVE List V5 synchronization state and incremental changes."""

import json
import subprocess
from pathlib import Path

import pytest

from cvelk.services.cve_list_v5_service import CVEListV5Service
from cvelk.utils.sync_state import SyncState


def test_sync_checkpoint_round_trip(mock_settings, tmp_path: Path) -> None:
    """Persist and reload the repository commit checkpoint."""
    mock_settings.data_dir = tmp_path
    service = CVEListV5Service(mock_settings)
    service.current_commit = lambda: "commit-123"  # type: ignore[method-assign]

    assert service.save_sync_commit() is True
    assert service.load_sync_commit() == "commit-123"


def test_sync_state_preserves_other_keys(tmp_path: Path) -> None:
    """Saving one checkpoint keeps the others."""
    state = SyncState(tmp_path / "state.json")
    state.set("commit", "abc")
    state.set("epss_score_date", "2026-10-24")

    assert state.get("commit") == "abc"
    assert state.get("epss_score_date") == "2026-10-24"
    assert SyncState(tmp_path / "missing.json").get("commit") is None


def _git(repo: Path, *args: str) -> None:
    subprocess.run(
        ["git", "-c", "user.name=test", "-c", "user.email=test@example.com", *args],
        cwd=repo,
        check=True,
        capture_output=True,
    )


def _write_record(repo: Path, cve_id: str) -> Path:
    year = cve_id.split("-")[1]
    path = repo / "cves" / year / "0xxx" / f"{cve_id}.json"
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps({"cveMetadata": {"cveId": cve_id, "state": "PUBLISHED"}}))
    return path


@pytest.fixture
def repo_service(mock_settings, tmp_path: Path) -> CVEListV5Service:
    """A V5 service over a real git repo with a checkpoint and one later commit.

    After the checkpoint, CVE-2024-0001 is modified, CVE-2024-0002 is deleted,
    and CVE-2024-0003 and CVE-2023-0009 are added. CVE-2022-0100 is unchanged.
    """
    repo = tmp_path / "cvelistV5"
    repo.mkdir()
    _git(repo, "init", "-q")
    first = _write_record(repo, "CVE-2024-0001")
    deleted = _write_record(repo, "CVE-2024-0002")
    _write_record(repo, "CVE-2022-0100")
    _git(repo, "add", "-A")
    _git(repo, "commit", "-q", "-m", "initial")

    mock_settings.data_dir = tmp_path / "data"
    mock_settings.cve_list_v5.local_path = repo
    service = CVEListV5Service(mock_settings)
    assert service.save_sync_commit() is True

    first.write_text(first.read_text() + "\n")
    deleted.unlink()
    _write_record(repo, "CVE-2024-0003")
    _write_record(repo, "CVE-2023-0009")
    _git(repo, "add", "-A")
    _git(repo, "commit", "-q", "-m", "update")
    return service


def test_changed_files_since_checkpoint(repo_service: CVEListV5Service) -> None:
    """Only added and modified records are returned."""
    names = [path.name for path in repo_service.iter_cve_files(changed_only=True)]

    assert names == ["CVE-2023-0009.json", "CVE-2024-0001.json", "CVE-2024-0003.json"]


def test_removed_cve_ids_since_checkpoint(repo_service: CVEListV5Service) -> None:
    """Deleted records are reported so the sync can remove them from the index."""
    assert repo_service.removed_cve_ids() == ["CVE-2024-0002"]


def test_years_filter_applies_to_changed_files(repo_service: CVEListV5Service) -> None:
    """The years filter limits incremental results too."""
    repo_service.years_filter = [2024]

    names = [path.name for path in repo_service.iter_cve_files(changed_only=True)]

    assert names == ["CVE-2024-0001.json", "CVE-2024-0003.json"]


def test_no_checkpoint_means_full_scan(mock_settings, tmp_path: Path) -> None:
    """Without a checkpoint there is nothing to diff against."""
    mock_settings.data_dir = tmp_path
    service = CVEListV5Service(mock_settings)

    assert service._changed_cve_files() is None
    assert service.removed_cve_ids() == []


def test_cve_file_path(mock_settings, tmp_path: Path) -> None:
    """Record paths follow the repository's year and thousands layout."""
    mock_settings.cve_list_v5.local_path = tmp_path
    service = CVEListV5Service(mock_settings)

    assert service.cve_file_path("CVE-1999-0999") == (
        tmp_path / "cves" / "1999" / "0xxx" / "CVE-1999-0999.json"
    )
    assert service.cve_file_path("cve-2024-12345") == (
        tmp_path / "cves" / "2024" / "12xxx" / "CVE-2024-12345.json"
    )
    assert service.cve_file_path("CVE-2024") is None
    assert service.cve_file_path("GHSA-2024-0001") is None


def test_changed_files_include_extra_ids(repo_service: CVEListV5Service) -> None:
    """Extra IDs (CVEs whose NVD record changed) are added once, if they exist."""
    names = [
        path.name
        for path in repo_service.iter_cve_files(
            changed_only=True,
            also_ids=["CVE-2022-0100", "CVE-2024-0001", "CVE-2021-0404"],
        )
    ]

    assert names == [
        "CVE-2023-0009.json",
        "CVE-2024-0001.json",
        "CVE-2024-0003.json",
        "CVE-2022-0100.json",
    ]


def test_extra_ids_honor_years_filter(repo_service: CVEListV5Service) -> None:
    """Extra IDs outside the years filter are skipped."""
    repo_service.years_filter = [2024]

    names = [
        path.name
        for path in repo_service.iter_cve_files(changed_only=True, also_ids=["CVE-2022-0100"])
    ]

    assert names == ["CVE-2024-0001.json", "CVE-2024-0003.json"]


def test_shallow_update_keeps_checkpoint_diffable(mock_settings, tmp_path: Path) -> None:
    """Updating a shallow clone fetches only the newest commit, and the diff still works."""
    upstream = tmp_path / "upstream"
    upstream.mkdir()
    _git(upstream, "init", "-q")

    def upstream_commit(cve_id: str) -> None:
        _write_record(upstream, cve_id)
        _git(upstream, "add", "-A")
        _git(upstream, "commit", "-q", "-m", cve_id)

    upstream_commit("CVE-2024-0001")
    mock_settings.data_dir = tmp_path / "data"
    mock_settings.cve_list_v5.local_path = tmp_path / "clone"
    mock_settings.cve_list_v5.repo_url = upstream.as_uri()
    mock_settings.cve_list_v5.use_shallow_clone = True
    service = CVEListV5Service(mock_settings)
    assert service.clone_or_update() is True

    # Checkpoint on an updated commit, which only the pin refers to after two more updates
    upstream_commit("CVE-2024-0002")
    assert service.clone_or_update() is True
    assert service.save_sync_commit() is True
    for cve_id in ("CVE-2024-0003", "CVE-2024-0004"):
        upstream_commit(cve_id)
        assert service.clone_or_update() is True

    # Expire everything unreferenced, as an eventual automatic gc would
    _git(service.repo_path, "reflog", "expire", "--expire=now", "--all")
    _git(service.repo_path, "gc", "-q", "--prune=now")

    names = [path.name for path in service.iter_cve_files(changed_only=True)]
    assert names == ["CVE-2024-0003.json", "CVE-2024-0004.json"]
    commits = subprocess.run(
        ["git", "rev-list", "--count", "HEAD"],
        cwd=service.repo_path,
        capture_output=True,
        text=True,
        check=True,
    )
    assert commits.stdout.strip() == "1"


def test_iter_cves_for_ids(repo_service: CVEListV5Service) -> None:
    """Only the named records are parsed; missing IDs and other years are skipped."""
    repo_service.years_filter = [2022, 2024]

    ids = [
        cve.cve_id
        for cve in repo_service.iter_cves_for_ids(
            ["CVE-2024-0003", "CVE-2022-0100", "CVE-2023-0009", "CVE-2021-0404"]
        )
    ]

    assert ids == ["CVE-2022-0100", "CVE-2024-0003"]


def test_deleted_record_is_reported_when_a_similar_one_is_added(
    mock_settings, tmp_path: Path
) -> None:
    """A deletion plus a similar new record in one sync is not mistaken for a rename."""
    repo = tmp_path / "cvelistV5"
    repo.mkdir()
    _git(repo, "init", "-q")
    body = {"containers": {"cna": {"descriptions": [{"lang": "en", "value": "x" * 2000}]}}}

    def write(cve_id: str) -> Path:
        path = repo / "cves" / "2024" / "0xxx" / f"{cve_id}.json"
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(json.dumps({"cveMetadata": {"cveId": cve_id}, **body}))
        return path

    deleted = write("CVE-2024-0003")
    _git(repo, "add", "-A")
    _git(repo, "commit", "-q", "-m", "initial")
    mock_settings.data_dir = tmp_path / "data"
    mock_settings.cve_list_v5.local_path = repo
    service = CVEListV5Service(mock_settings)
    assert service.save_sync_commit() is True

    deleted.unlink()
    write("CVE-2024-0004")
    _git(repo, "add", "-A")
    _git(repo, "commit", "-q", "-m", "delete one record, add another")

    assert service.removed_cve_ids() == ["CVE-2024-0003"]
    assert [path.name for path in service.iter_cve_files(changed_only=True)] == [
        "CVE-2024-0004.json"
    ]
