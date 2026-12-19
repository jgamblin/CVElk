"""Fixtures for integration tests against a real Elasticsearch and Kibana.

Set ``CVELK_IT_ELASTICSEARCH_HOST`` (and ``CVELK_IT_KIBANA_HOST`` for the Kibana
tests) to run them, for example against the development stack:

    CVELK_IT_ELASTICSEARCH_HOST=http://localhost:9200 \\
    CVELK_IT_KIBANA_HOST=http://localhost:5601 \\
    pytest tests/integration

Without them the tests are skipped. Each test gets its own index and Kibana
space, which are deleted afterwards, so existing data is left alone.
"""

import os
import uuid
from collections.abc import Iterator

import httpx
import pytest

from cvelk.config import Settings
from cvelk.models.cve import CVSSMetrics, CVSSVersion, Severity
from cvelk.models.kev import KEVCatalog
from cvelk.services import ElasticsearchService, EPSSService, KEVService

ES_HOST = os.environ.get("CVELK_IT_ELASTICSEARCH_HOST")
KIBANA_HOST = os.environ.get("CVELK_IT_KIBANA_HOST")
KIBANA_HEADERS = {"kbn-xsrf": "true"}


@pytest.fixture(autouse=True)
def _require_elasticsearch() -> None:
    if not ES_HOST:
        pytest.skip("Set CVELK_IT_ELASTICSEARCH_HOST to run integration tests")


@pytest.fixture
def it_settings(tmp_path) -> Settings:
    """Settings for a throwaway index, Kibana space and data directory."""
    run_id = f"cvelk-it-{uuid.uuid4().hex[:8]}"
    data_dir = tmp_path / "data"
    return Settings(
        elasticsearch={"host": ES_HOST, "index_name": run_id},
        kibana={"host": KIBANA_HOST or "http://localhost:5601", "space_id": run_id},
        data_dir=data_dir,
        cve_list_v5={"local_path": data_dir / "cvelistV5"},
    )


@pytest.fixture
def es(it_settings) -> Iterator[ElasticsearchService]:
    """Elasticsearch service whose index is deleted after the test."""
    service = ElasticsearchService(it_settings)
    assert service.ping(), f"Elasticsearch at {ES_HOST} is not reachable"
    yield service
    service.client.indices.delete(
        index=it_settings.elasticsearch.index_name, ignore_unavailable=True
    )
    service.close()


@pytest.fixture
def full_cve(sample_cve, mock_settings, sample_epss_csv, sample_kev_response):
    """A CVE with every optional field filled in, including EPSS and KEV data."""
    sample_cve.cvss_v4 = CVSSMetrics(
        version=CVSSVersion.V40,
        vector_string="CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N",
        base_score=9.3,
        base_severity=Severity.CRITICAL,
    )
    epss = EPSSService(mock_settings)
    epss._data = epss._parse_csv(sample_epss_csv)
    kev = KEVService(mock_settings)
    kev._catalog = KEVCatalog.from_api(sample_kev_response)
    epss.enrich_cve(sample_cve)
    kev.enrich_cve(sample_cve)
    assert sample_cve.is_kev
    return sample_cve


@pytest.fixture
def kibana_space(it_settings) -> Iterator[str]:
    """A Kibana space that is deleted after the test."""
    if not KIBANA_HOST:
        pytest.skip("Set CVELK_IT_KIBANA_HOST to run Kibana integration tests")
    space = it_settings.kibana.space_id
    response = httpx.post(
        f"{KIBANA_HOST}/api/spaces/space",
        headers=KIBANA_HEADERS,
        json={"id": space, "name": space},
        timeout=30,
    )
    response.raise_for_status()
    yield space
    httpx.delete(f"{KIBANA_HOST}/api/spaces/space/{space}", headers=KIBANA_HEADERS, timeout=30)
