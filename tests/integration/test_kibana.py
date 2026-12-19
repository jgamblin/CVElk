"""`cvelk setup` against a real Kibana."""

import json
from pathlib import Path

import httpx
import pytest

from cvelk.services import KibanaService

from .conftest import KIBANA_HEADERS, KIBANA_HOST

pytestmark = pytest.mark.integration

DASHBOARD_FILE = (
    Path(__file__).parents[2] / "src" / "cvelk" / "resources" / "dashboards" / "cvelk.ndjson"
)


def _get(space: str, path: str) -> dict:
    response = httpx.get(f"{KIBANA_HOST}/s/{space}{path}", headers=KIBANA_HEADERS, timeout=30)
    response.raise_for_status()
    result: dict = response.json()
    return result


def _expected_panel_count() -> int:
    for line in DASHBOARD_FILE.read_text().splitlines():
        obj = json.loads(line)
        if obj.get("type") == "dashboard":
            return len(json.loads(obj["attributes"]["panelsJSON"]))
    raise AssertionError("No dashboard in the NDJSON file")


async def test_setup_imports_a_working_dashboard(es, full_cve, it_settings, kibana_space) -> None:
    """Setup creates the data view and a dashboard whose references all resolve."""
    es.ensure_index()
    es.bulk_index_cves([full_cve])
    es.refresh()

    result = await KibanaService(it_settings).setup_cvelk_dashboard(DASHBOARD_FILE)

    assert "error" not in result["data_view"], result["data_view"]
    assert result["import"].get("success") is True, result["import"]
    assert result["import"].get("errors", []) == []
    assert "dashboard_url" in result

    dashboards = _get(kibana_space, "/api/saved_objects/_find?type=dashboard")["saved_objects"]
    assert len(dashboards) == 1
    panels = json.loads(dashboards[0]["attributes"]["panelsJSON"])
    assert len(panels) == _expected_panel_count()

    # Every data view a panel points at exists and reads this run's index. By-value
    # Lens panels keep their references inside the panel, not on the dashboard.
    data_view_ids = {
        ref["id"]
        for panel in panels
        for ref in panel.get("embeddableConfig", {}).get("attributes", {}).get("references", [])
        if ref["type"] == "index-pattern"
    }
    assert data_view_ids
    for data_view_id in data_view_ids:
        data_view = _get(kibana_space, f"/api/data_views/data_view/{data_view_id}")["data_view"]
        assert data_view["title"] == it_settings.elasticsearch.index_name
        assert "cvssVersion" in data_view["runtimeFieldMap"]


async def test_setup_can_run_twice(es, it_settings, kibana_space) -> None:
    """Re-running setup overwrites the existing objects instead of failing."""
    es.ensure_index()
    service = KibanaService(it_settings)

    await service.setup_cvelk_dashboard(DASHBOARD_FILE)
    result = await service.setup_cvelk_dashboard(DASHBOARD_FILE)

    assert "error" not in result["data_view"], result["data_view"]
    assert result["import"].get("errors", []) == []
    dashboards = _get(kibana_space, "/api/saved_objects/_find?type=dashboard")["saved_objects"]
    assert len(dashboards) == 1
