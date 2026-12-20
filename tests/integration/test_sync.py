"""`cvelk sync` end to end: a local CVE List V5 repository into a real Elasticsearch."""

import json
import subprocess
from pathlib import Path
from typing import Any

import pytest

from cvelk import cli

pytestmark = pytest.mark.integration


def _git(repo: Path, *args: str) -> None:
    subprocess.run(
        ["git", "-c", "user.name=test", "-c", "user.email=test@example.com", *args],
        cwd=repo,
        check=True,
        capture_output=True,
    )


def _record(cve_id: str, description: str, state: str = "PUBLISHED") -> dict[str, Any]:
    """A CVE JSON 5.x record shaped like the ones in the real repository."""
    cna: dict[str, Any] = {
        "descriptions": [{"lang": "en", "value": description}],
        "metrics": [
            {
                "cvssV3_1": {
                    "version": "3.1",
                    "vectorString": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
                    "baseScore": 9.8,
                    "baseSeverity": "CRITICAL",
                }
            }
        ],
        "problemTypes": [{"descriptions": [{"cweId": "CWE-78", "lang": "en"}]}],
        "references": [{"url": f"https://example.com/{cve_id}"}],
    }
    if state == "REJECTED":
        cna = {"rejectedReasons": [{"lang": "en", "value": description}]}
    return {
        "dataType": "CVE_RECORD",
        "dataVersion": "5.1",
        "cveMetadata": {
            "cveId": cve_id,
            "state": state,
            "assignerShortName": "example",
            "datePublished": "2024-01-15T10:30:00.000Z",
            "dateUpdated": "2024-02-01T08:00:00.000Z",
        },
        "containers": {
            "cna": cna,
            "adp": [
                {
                    "providerMetadata": {"shortName": "CISA-ADP"},
                    "metrics": [
                        {
                            "other": {
                                "type": "ssvc",
                                "content": {
                                    "role": "CISA Coordinator",
                                    "version": "2.0.3",
                                    "options": [
                                        {"Exploitation": "poc"},
                                        {"Automatable": "yes"},
                                        {"Technical Impact": "total"},
                                    ],
                                },
                            }
                        }
                    ],
                }
            ],
        },
    }


def _write(repo: Path, cve_id: str, description: str, state: str = "PUBLISHED") -> Path:
    year, number = cve_id.split("-")[1:]
    path = repo / "cves" / year / f"{int(number) // 1000}xxx" / f"{cve_id}.json"
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(_record(cve_id, description, state), indent=2))
    return path


@pytest.fixture
def upstream(tmp_path, it_settings) -> Path:
    """A git repository standing in for CVEProject/cvelistV5."""
    repo = tmp_path / "upstream"
    repo.mkdir()
    _git(repo, "init", "-q", "-b", "main")
    _write(repo, "CVE-2024-0001", "Command injection in the original record.")
    _write(repo, "CVE-2024-0002", "Will be rejected later.")
    _write(repo, "CVE-2024-0003", "Will be deleted later.")
    _write(repo, "CVE-2024-1500", "Duplicate of CVE-2024-0001.", state="REJECTED")
    _git(repo, "add", "-A")
    _git(repo, "commit", "-q", "-m", "initial records")
    it_settings.cve_list_v5.repo_url = repo.as_uri()
    return repo


async def _sync(settings, *, incremental: bool) -> None:
    await cli._run_sync_v5(
        settings,
        skip_nvd=True,
        skip_epss=True,
        skip_kev=True,
        batch_size=2,
        incremental=incremental,
    )


def _ids(es) -> list[str]:
    es.refresh()
    hits = es.search_cves({"match_all": {}})
    return sorted(doc["cveId"] for doc in hits)


async def test_full_then_incremental_sync(es, it_settings, upstream) -> None:
    """A full sync indexes published records; an incremental one applies only the changes."""
    await _sync(it_settings, incremental=False)

    assert _ids(es) == ["CVE-2024-0001", "CVE-2024-0002", "CVE-2024-0003"]
    doc = es.get_cve("CVE-2024-0001")
    assert doc is not None
    assert doc["baseScore"] == 9.8
    assert doc["primaryCwe"] == "CWE-78"

    _write(upstream, "CVE-2024-0001", "Command injection, updated description.")
    _write(upstream, "CVE-2024-0002", "Not a vulnerability.", state="REJECTED")
    (upstream / "cves" / "2024" / "0xxx" / "CVE-2024-0003.json").unlink()
    _write(upstream, "CVE-2024-0004", "A new record.")
    _git(upstream, "add", "-A")
    _git(upstream, "commit", "-q", "-m", "update records")

    await _sync(it_settings, incremental=True)

    assert _ids(es) == ["CVE-2024-0001", "CVE-2024-0004"]
    doc = es.get_cve("CVE-2024-0001")
    assert doc is not None
    assert doc["description"] == "Command injection, updated description."


async def test_incremental_sync_with_nothing_new_changes_nothing(es, it_settings, upstream) -> None:
    """A second incremental run with no upstream commits leaves the index as it was."""
    await _sync(it_settings, incremental=False)
    es.refresh()
    before = es.count()

    await _sync(it_settings, incremental=True)

    assert _ids(es) == ["CVE-2024-0001", "CVE-2024-0002", "CVE-2024-0003"]
    assert es.count() == before


async def test_incremental_sync_reloads_an_emptied_index(es, it_settings, upstream) -> None:
    """If Elasticsearch loses the index, the next incremental sync loads everything again."""
    await _sync(it_settings, incremental=False)
    es.client.indices.delete(index=it_settings.elasticsearch.index_name)

    await _sync(it_settings, incremental=True)

    assert _ids(es) == ["CVE-2024-0001", "CVE-2024-0002", "CVE-2024-0003"]
