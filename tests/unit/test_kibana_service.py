"""Tests for Kibana dashboard setup."""

import json
from pathlib import Path

import httpx
import pytest

from cvelk.services.kibana_service import KibanaService

DASHBOARD = Path(__file__).parents[2] / "src/cvelk/resources/dashboards/cvelk.ndjson"


@pytest.fixture
def kibana(monkeypatch):
    """Route Kibana HTTP calls to a fake server that records them."""
    calls: list[httpx.Request] = []
    real_client = httpx.AsyncClient

    def handler(request: httpx.Request) -> httpx.Response:
        calls.append(request)
        path = request.url.path
        if request.method == "DELETE":
            return httpx.Response(404)
        if path.endswith("/api/data_views/data_view"):
            body = json.loads(request.content)
            return httpx.Response(200, json={"data_view": {"id": body["data_view"]["id"]}})
        if path.endswith("/api/saved_objects/_find"):
            return httpx.Response(200, json={"saved_objects": [{"id": "9.5.5"}]})
        if path.endswith("/api/saved_objects/_import"):
            ids = [
                (obj["type"], obj["id"])
                for line in request.content.split(b"\n")
                if line.startswith(b"{")
                for obj in [json.loads(line)]
                if "type" in obj
            ]
            return httpx.Response(
                200,
                json={
                    "success": True,
                    "successCount": len(ids),
                    "successResults": [{"type": t, "id": i} for t, i in ids],
                },
            )
        return httpx.Response(200, json={})

    def client(**kwargs):
        return real_client(transport=httpx.MockTransport(handler), **kwargs)

    monkeypatch.setattr(httpx, "AsyncClient", client)
    return calls


def _uploaded_ndjson(calls: list[httpx.Request]) -> bytes:
    request = next(r for r in calls if r.url.path.endswith("/_import"))
    return request.content


async def test_setup_in_default_space_keeps_ids(kibana, mock_settings) -> None:
    """The default space uses the IDs from the bundled dashboard file."""
    result = await KibanaService(mock_settings).setup_cvelk_dashboard(DASHBOARD)

    data_view = next(r for r in kibana if r.url.path == "/api/data_views/data_view")
    assert json.loads(data_view.content)["data_view"]["id"] == "cves-data-view"
    assert result["dashboard_url"].endswith("/app/dashboards#/view/cvelk-main-dashboard")
    assert b"cves-data-view-" not in _uploaded_ndjson(kibana)


async def test_dashboard_url_uses_public_url(kibana, mock_settings) -> None:
    """The printed link uses KIBANA_PUBLIC_URL while API calls keep KIBANA_HOST."""
    mock_settings.kibana.host = "http://kib01:5601"
    mock_settings.kibana.public_url = "http://localhost:5601/"
    mock_settings.kibana.space_id = "team"

    result = await KibanaService(mock_settings).setup_cvelk_dashboard(DASHBOARD)

    assert {r.url.host for r in kibana} == {"kib01"}
    assert result["dashboard_url"] == (
        "http://localhost:5601/s/team/app/dashboards#/view/cvelk-main-dashboard-team"
    )


async def test_setup_in_other_space_uses_space_ids(kibana, mock_settings) -> None:
    """Other spaces get their own data view and dashboard IDs, used consistently."""
    mock_settings.kibana.space_id = "team"

    result = await KibanaService(mock_settings).setup_cvelk_dashboard(DASHBOARD)

    data_view = next(r for r in kibana if r.url.path.endswith("/api/data_views/data_view"))
    assert data_view.url.path == "/s/team/api/data_views/data_view"
    assert json.loads(data_view.content)["data_view"]["id"] == "cves-data-view-team"

    uploaded = _uploaded_ndjson(kibana).decode()
    assert '"id":"cvelk-main-dashboard-team"' in uploaded
    # Every panel reference points at the space's own data view
    assert uploaded.count("cves-data-view-team") == uploaded.count("cves-data-view")
    assert result["dashboard_url"].endswith(
        "/s/team/app/dashboards#/view/cvelk-main-dashboard-team"
    )
