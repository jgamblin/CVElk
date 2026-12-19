"""Tests for the NVD API service."""

from contextlib import asynccontextmanager
from datetime import UTC, datetime, timedelta, timezone

import httpx
import pytest
from tenacity import RetryError

from cvelk.services import nvd_service
from cvelk.services.nvd_service import NVDService, date_windows
from cvelk.utils.http_client import NonRetryableHTTPError


def vuln(cve_id: str) -> dict:
    """A minimal NVD vulnerability item."""
    return {
        "cve": {
            "id": cve_id,
            "published": "2024-01-15T10:30:00.000",
            "lastModified": "2024-01-16T14:00:00.000",
            "vulnStatus": "Analyzed",
            "descriptions": [{"lang": "en", "value": "test"}],
        }
    }


@pytest.fixture
def nvd(monkeypatch, mock_settings):
    """An NVD service whose HTTP requests go to ``nvd.handler``, with no retry waits."""
    monkeypatch.setattr(nvd_service, "RETRY_MIN_WAIT", 0)
    monkeypatch.setattr(nvd_service, "RETRY_MAX_WAIT", 0)
    mock_settings.nvd.rate_limit = 50
    mock_settings.nvd.max_retries = 3
    service = NVDService(mock_settings)
    service.requests: list[httpx.Request] = []

    def transport(request: httpx.Request) -> httpx.Response:
        service.requests.append(request)
        return service.handler(request)

    @asynccontextmanager
    async def client(**_kwargs):
        async with httpx.AsyncClient(transport=httpx.MockTransport(transport)) as c:
            yield c

    monkeypatch.setattr(nvd_service, "create_http_client", client)
    return service


def paged_handler(ids: list[str], page_size: int):
    """Serve ``ids`` in pages of ``page_size`` according to startIndex."""

    def handler(request: httpx.Request) -> httpx.Response:
        start = int(request.url.params["startIndex"])
        items = [vuln(cve_id) for cve_id in ids[start : start + page_size]]
        return httpx.Response(200, json={"totalResults": len(ids), "vulnerabilities": items})

    return handler


def test_date_windows_respect_api_limit() -> None:
    """Long ranges are split into windows of at most 120 days."""
    start = datetime(2024, 1, 1, tzinfo=UTC)
    windows = date_windows(start, start + timedelta(days=300))

    assert [(end - begin).days for begin, end in windows] == [120, 120, 60]
    assert windows[0][0] == start
    assert all(windows[i][1] == windows[i + 1][0] for i in range(len(windows) - 1))
    assert date_windows(start, start) == []


def test_dates_are_sent_in_utc(mock_settings) -> None:
    """Timezone-aware dates are converted to UTC before formatting."""
    eastern = timezone(timedelta(hours=-5))
    params = NVDService(mock_settings)._build_params(
        start_date=datetime(2024, 1, 1, 20, 0, tzinfo=eastern),
        end_date=datetime(2024, 1, 2, tzinfo=UTC),
    )

    assert params["lastModStartDate"] == "2024-01-02T01:00:00.000Z"
    assert params["lastModEndDate"] == "2024-01-02T00:00:00.000Z"


async def test_fetch_pages_paginates_and_resumes(nvd) -> None:
    """Pages report where the next one starts, and a fetch can resume from an index."""
    ids = [f"CVE-2024-000{i}" for i in range(5)]
    nvd.handler = paged_handler(ids, page_size=2)

    pages = [page async for page in nvd.fetch_pages(start_index=1)]

    assert [[cve.cve_id for cve in page.cves] for page in pages] == [
        ["CVE-2024-0001", "CVE-2024-0002"],
        ["CVE-2024-0003", "CVE-2024-0004"],
    ]
    assert [page.next_index for page in pages] == [3, 5]
    assert pages[0].total_results == 5


async def test_fetch_modified_splits_long_ranges(nvd) -> None:
    """A 200-day range becomes two API queries within the 120-day limit."""
    nvd.handler = paged_handler([], page_size=10)
    since = datetime(2024, 1, 1, tzinfo=UTC)

    pages = [page async for page in nvd.fetch_modified(since, since + timedelta(days=200))]

    assert pages == []
    assert [
        (r.url.params["lastModStartDate"], r.url.params["lastModEndDate"]) for r in nvd.requests
    ] == [
        ("2024-01-01T00:00:00.000Z", "2024-04-30T00:00:00.000Z"),
        ("2024-04-30T00:00:00.000Z", "2024-07-19T00:00:00.000Z"),
    ]


async def test_rate_limit_403_is_retried(nvd) -> None:
    """NVD's 403 rate-limit responses are retried instead of failing the sync."""
    responses = iter([httpx.Response(403), httpx.Response(503)])
    ok = paged_handler(["CVE-2024-0001"], page_size=10)
    nvd.handler = lambda request: next(responses, None) or ok(request)

    cves = [cve async for cve in nvd.fetch_cves()]

    assert [cve.cve_id for cve in cves] == ["CVE-2024-0001"]
    assert len(nvd.requests) == 3


async def test_retries_are_limited_by_settings(nvd) -> None:
    """After max_retries attempts the error is raised."""
    nvd.handler = lambda _request: httpx.Response(403)

    with pytest.raises(RetryError):
        [cve async for cve in nvd.fetch_cves()]

    assert len(nvd.requests) == 3


async def test_bad_request_is_not_retried(nvd) -> None:
    """Client errors other than rate limiting fail immediately."""
    nvd.handler = lambda _request: httpx.Response(404)

    with pytest.raises(NonRetryableHTTPError):
        [cve async for cve in nvd.fetch_cves()]

    assert len(nvd.requests) == 1
