"""NVD 2.0 API service for fetching CVE data.

This service implements the NVD 2.0 API with proper rate limiting,
pagination, and retry logic.

API Documentation: https://nvd.nist.gov/developers/vulnerabilities
"""

from collections.abc import AsyncGenerator, Awaitable, Callable
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from typing import Any

import httpx
from loguru import logger

from cvelk.config import Settings
from cvelk.models.cve import CVE
from cvelk.utils.http_client import (
    RateLimiter,
    RetryableHTTPError,
    create_http_client,
    create_retry_decorator,
    handle_response,
)

# The API rejects lastModStartDate/lastModEndDate ranges longer than 120 days.
MAX_DATE_RANGE = timedelta(days=120)

# Shortest and longest wait between retries, in seconds. NVD asks clients to
# wait at least 6 seconds between requests.
RETRY_MIN_WAIT = 6
RETRY_MAX_WAIT = 120


@dataclass
class NVDPage:
    """One page of NVD API results."""

    cves: list[CVE]
    next_index: int
    total_results: int


def date_windows(
    start: datetime,
    end: datetime,
    max_span: timedelta = MAX_DATE_RANGE,
) -> list[tuple[datetime, datetime]]:
    """Split a date range into consecutive windows no longer than ``max_span``."""
    windows: list[tuple[datetime, datetime]] = []
    window_start = start
    while window_start < end:
        window_end = min(window_start + max_span, end)
        windows.append((window_start, window_end))
        window_start = window_end
    return windows


class NVDService:
    """Service for interacting with the NVD 2.0 API.

    Handles CVE data fetching with:
    - Automatic pagination
    - Rate limiting (5 req/30s without API key, 50 req/30s with)
    - Retry logic with exponential backoff, including NVD's 403 rate-limit responses
    - Incremental updates using last modified dates, split into 120-day windows
    """

    def __init__(self, settings: Settings):
        """Initialize NVD service.

        Args:
            settings: Application settings.
        """
        self.settings = settings
        self.base_url = settings.nvd.base_url

        # Determine rate limit based on API key presence
        self.rate_limiter = RateLimiter(
            requests_per_window=settings.nvd.effective_rate_limit,
            window_seconds=30,
        )

        # Build headers
        self.headers: dict[str, str] = {
            "Accept": "application/json",
            "User-Agent": "CVElk/2.0 (https://github.com/jgamblin/CVElk)",
        }
        if settings.nvd.api_key:
            self.headers["apiKey"] = settings.nvd.api_key.get_secret_value()

        self._fetch_page: Callable[[httpx.AsyncClient, dict[str, Any]], Awaitable[dict[str, Any]]]
        self._fetch_page = create_retry_decorator(
            max_attempts=settings.nvd.max_retries,
            min_wait=RETRY_MIN_WAIT,
            max_wait=RETRY_MAX_WAIT,
        )(self._request_page)

    async def fetch_pages(
        self,
        *,
        start_date: datetime | None = None,
        end_date: datetime | None = None,
        cve_id: str | None = None,
        keyword: str | None = None,
        results_per_page: int | None = None,
        start_index: int = 0,
    ) -> AsyncGenerator[NVDPage, None]:
        """Fetch pages of CVEs from the NVD API.

        Args:
            start_date: Filter CVEs modified after this date.
            end_date: Filter CVEs modified before this date.
            cve_id: Fetch a specific CVE by ID.
            keyword: Search CVEs by keyword in description.
            results_per_page: Number of results per API page.
            start_index: Result index to start from, for resuming a fetch.

        Yields:
            Pages of parsed CVEs, with the index the next page starts at.
        """
        params = self._build_params(
            start_date=start_date,
            end_date=end_date,
            cve_id=cve_id,
            keyword=keyword,
            results_per_page=results_per_page,
        )

        next_index = start_index
        total_results = None

        async with create_http_client(timeout=self.settings.nvd.timeout) as client:
            while True:
                params["startIndex"] = next_index
                data = await self._fetch_page(client, params)

                if total_results is None:
                    total_results = int(data.get("totalResults", 0))
                    logger.info(f"NVD API reports {total_results} total CVEs matching criteria")

                vulnerabilities = data.get("vulnerabilities", [])
                if not vulnerabilities:
                    break

                cves: list[CVE] = []
                for vuln in vulnerabilities:
                    try:
                        cves.append(CVE.from_nvd_api(vuln))
                    except Exception as e:
                        cve_id_str = vuln.get("cve", {}).get("id", "unknown")
                        logger.error(f"Failed to parse CVE {cve_id_str}: {e}")

                next_index += len(vulnerabilities)
                logger.info(f"Fetched {next_index}/{total_results} CVEs")
                yield NVDPage(cves=cves, next_index=next_index, total_results=total_results)

                if next_index >= total_results:
                    break

    async def fetch_cves(
        self,
        start_date: datetime | None = None,
        end_date: datetime | None = None,
        cve_id: str | None = None,
        keyword: str | None = None,
        results_per_page: int | None = None,
    ) -> AsyncGenerator[CVE, None]:
        """Fetch CVEs from NVD API with automatic pagination.

        The date range must be 120 days or shorter; use ``fetch_modified`` for
        longer ranges.

        Args:
            start_date: Filter CVEs modified after this date.
            end_date: Filter CVEs modified before this date.
            cve_id: Fetch a specific CVE by ID.
            keyword: Search CVEs by keyword in description.
            results_per_page: Number of results per API page.

        Yields:
            CVE instances parsed from API responses.
        """
        async for page in self.fetch_pages(
            start_date=start_date,
            end_date=end_date,
            cve_id=cve_id,
            keyword=keyword,
            results_per_page=results_per_page,
        ):
            for cve in page.cves:
                yield cve

    async def fetch_modified(
        self,
        since: datetime,
        until: datetime | None = None,
    ) -> AsyncGenerator[NVDPage, None]:
        """Fetch pages of CVEs modified in a date range of any length.

        The range is split into windows the API accepts.

        Args:
            since: Start of the range.
            until: End of the range (default: now).

        Yields:
            Pages of parsed CVEs.
        """
        until = until or datetime.now(UTC)
        for window_start, window_end in date_windows(since, until):
            async for page in self.fetch_pages(start_date=window_start, end_date=window_end):
                yield page

    async def fetch_cve(self, cve_id: str) -> CVE | None:
        """Fetch a single CVE by ID.

        Args:
            cve_id: CVE identifier (e.g., CVE-2024-12345).

        Returns:
            CVE instance if found, None otherwise.
        """
        async for cve in self.fetch_cves(cve_id=cve_id):
            return cve
        return None

    async def fetch_recent(self, days: int = 7) -> AsyncGenerator[CVE, None]:
        """Fetch CVEs modified in the last N days.

        Args:
            days: Number of days to look back.

        Yields:
            CVE instances.
        """
        until = datetime.now(UTC)
        async for page in self.fetch_modified(until - timedelta(days=days), until):
            for cve in page.cves:
                yield cve

    async def fetch_all(self) -> AsyncGenerator[CVE, None]:
        """Fetch all CVEs from NVD.

        Warning: This can take a very long time and make many API requests.

        Yields:
            CVE instances.
        """
        logger.warning("Fetching ALL CVEs from NVD. This may take several hours.")
        async for cve in self.fetch_cves():
            yield cve

    def _build_params(
        self,
        start_date: datetime | None = None,
        end_date: datetime | None = None,
        cve_id: str | None = None,
        keyword: str | None = None,
        results_per_page: int | None = None,
    ) -> dict[str, Any]:
        """Build query parameters for NVD API request.

        Args:
            start_date: Filter by modification date start.
            end_date: Filter by modification date end.
            cve_id: Specific CVE ID to fetch.
            keyword: Keyword search in description.
            results_per_page: Results per page.

        Returns:
            Dictionary of query parameters.
        """
        params: dict[str, Any] = {
            "resultsPerPage": results_per_page or self.settings.nvd.results_per_page,
        }

        if cve_id:
            params["cveId"] = cve_id.upper()

        if keyword:
            params["keywordSearch"] = keyword

        # NVD API requires ISO 8601 format with timezone (Z suffix for UTC)
        if start_date:
            params["lastModStartDate"] = _format_date(start_date)

        if end_date:
            params["lastModEndDate"] = _format_date(end_date)

        return params

    async def _request_page(
        self,
        client: httpx.AsyncClient,
        params: dict[str, Any],
    ) -> dict[str, Any]:
        """Request a single page of results from NVD API, without retries.

        Args:
            client: HTTP client instance.
            params: Query parameters.

        Returns:
            Parsed JSON response.

        Raises:
            RetryableHTTPError: For rate limiting (403 or 429) and server errors.
            NonRetryableHTTPError: For other client errors.
        """
        await self.rate_limiter.acquire()

        logger.debug(f"Fetching NVD page with params: {params}")
        response = await client.get(
            self.base_url,
            params=params,
            headers=self.headers,
        )

        # NVD answers 403 when a client goes over its rate limit
        if response.status_code == httpx.codes.FORBIDDEN:
            logger.warning("Rate limited by NVD (HTTP 403)")
            raise RetryableHTTPError("HTTP 403: rate limited by NVD", response.status_code)

        return await handle_response(response)

    async def get_stats(self) -> dict[str, Any]:
        """Get statistics about available CVE data.

        Returns:
            Dictionary with total CVE count and date range.
        """
        params = {"resultsPerPage": 1}

        async with create_http_client(timeout=self.settings.nvd.timeout) as client:
            data = await self._fetch_page(client, params)

            return {
                "total_cves": data.get("totalResults", 0),
                "format": data.get("format", ""),
                "version": data.get("version", ""),
                "timestamp": data.get("timestamp", ""),
            }


def _format_date(value: datetime) -> str:
    """Format a datetime in UTC the way the NVD API expects."""
    if value.tzinfo is not None:
        value = value.astimezone(UTC)
    return value.strftime("%Y-%m-%dT%H:%M:%S.000Z")
