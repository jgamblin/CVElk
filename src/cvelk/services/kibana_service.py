"""Kibana service for CVElk.

Handles Kibana operations including:
- Dashboard import/export
- Index pattern creation
- Theme configuration
"""

import base64
from collections.abc import Mapping
from pathlib import Path
from typing import Any

import anyio
import httpx
from loguru import logger

from cvelk.config import Settings

# IDs the bundled dashboard NDJSON uses for its saved objects
DATA_VIEW_ID = "cves-data-view"
DASHBOARD_ID = "cvelk-main-dashboard"


class KibanaService:
    """Service for Kibana operations.

    Provides methods to configure Kibana dashboards,
    index patterns, and settings.
    """

    def __init__(self, settings: Settings):
        """Initialize Kibana service.

        Args:
            settings: Application settings.
        """
        self.settings = settings
        self.base_url = settings.kibana.host.rstrip("/")
        # Links printed for the user; the API keeps using KIBANA_HOST
        self.public_url = (settings.kibana.public_url or settings.kibana.host).rstrip("/")
        self._headers = {
            "kbn-xsrf": "true",
            "Content-Type": "application/json",
        }

        # Add authentication if password is set
        if settings.kibana.password.get_secret_value():
            password = settings.kibana.password.get_secret_value()
            credentials = f"{settings.kibana.username}:{password}"
            encoded = base64.b64encode(credentials.encode()).decode()
            self._headers["Authorization"] = f"Basic {encoded}"

    def _object_id(self, base_id: str) -> str:
        """Return the saved object ID to use in the configured space.

        Kibana requires data view and dashboard IDs to be unique across all
        spaces, so spaces other than the default one get their own IDs.
        """
        space = self.settings.kibana.space_id
        if space and space != "default":
            return f"{base_id}-{space}"
        return base_id

    def _url(self, path: str, base: str | None = None) -> str:
        """Build full URL for Kibana API endpoint.

        Args:
            path: API path.
            base: Kibana address to use instead of KIBANA_HOST.

        Returns:
            Full URL.
        """
        base = base or self.base_url
        space = self.settings.kibana.space_id
        if space and space != "default":
            return f"{base}/s/{space}{path}"
        return f"{base}{path}"

    async def ping(self) -> bool:
        """Check if Kibana is reachable.

        Returns:
            True if connection successful.
        """
        try:
            async with httpx.AsyncClient(timeout=10) as client:
                response = await client.get(
                    f"{self.base_url}/api/status",
                    headers=self._headers,
                )
                return bool(response.status_code == 200)
        except Exception as e:
            logger.error(f"Kibana ping failed: {e}")
            return False

    async def set_dark_theme(self) -> bool:
        """Set Kibana to use dark theme.

        Returns:
            True if successful.
        """
        logger.info("Setting Kibana dark theme")

        if await self._update_config({"theme:darkMode": True}, "dark theme"):
            logger.info("Dark theme enabled")
            return True
        return False

    async def _update_config(self, attributes: dict[str, Any], description: str) -> bool:
        """Update Kibana's versioned config object after startup migration."""
        try:
            async with httpx.AsyncClient(timeout=10) as client:
                config_response = await client.get(
                    self._url("/api/saved_objects/_find?type=config&per_page=100"),
                    headers=self._headers,
                )
                if config_response.status_code != 200:
                    logger.warning("Could not find Kibana configuration")
                    return False

                saved_objects = config_response.json().get("saved_objects", [])
                version = saved_objects[0].get("id") if saved_objects else None
                if not isinstance(version, str):
                    logger.warning("Kibana configuration is not available yet")
                    return False

                url = self._url(f"/api/saved_objects/config/{version}?overwrite=true")
                for attempt in range(5):
                    response = await client.put(
                        url,
                        headers=self._headers,
                        json={"attributes": attributes},
                    )
                    if response.status_code == 200:
                        return True
                    if response.status_code != 404 or attempt == 4:
                        logger.warning(
                            f"Failed to set Kibana {description}: {response.status_code}"
                        )
                        return False
                    await anyio.sleep(1)
                return False
        except Exception as e:
            logger.error(f"Failed to set Kibana {description}: {e}")
            return False

    async def import_saved_objects(
        self,
        file_path: str | Path,
        overwrite: bool = True,
        id_replacements: Mapping[str, str] | None = None,
    ) -> dict[str, Any]:
        """Import saved objects (dashboards, visualizations, etc.) from NDJSON file.

        Args:
            file_path: Path to NDJSON file with saved objects.
            overwrite: Whether to overwrite existing objects.
            id_replacements: Saved object IDs to rename, everywhere they appear
                in the file (object IDs and references, including references
                inside dashboard panels).

        Returns:
            Import result dictionary.
        """
        url = self._url("/api/saved_objects/_import")
        if overwrite:
            url += "?overwrite=true"

        file_path = Path(file_path)
        if not file_path.exists():
            logger.error(f"File not found: {file_path}")
            return {"error": "File not found"}

        logger.info(f"Importing saved objects from {file_path}")

        try:
            async with httpx.AsyncClient(timeout=30) as client:
                # Read file content
                content = file_path.read_bytes()
                for old_id, new_id in (id_replacements or {}).items():
                    if old_id != new_id:
                        content = content.replace(old_id.encode(), new_id.encode())

                # Use multipart form upload
                files = {"file": (file_path.name, content, "application/ndjson")}

                # Remove Content-Type header for multipart
                headers = {k: v for k, v in self._headers.items() if k != "Content-Type"}

                response = await client.post(
                    url,
                    headers=headers,
                    files=files,
                )

                if response.status_code == 200:
                    result: dict[str, Any] = response.json()
                    logger.info(
                        f"Import complete: {result.get('successCount', 0)} success, "
                        f"{len(result.get('errors', []))} errors"
                    )
                    return result

                logger.error(f"Import failed: {response.status_code} - {response.text}")
                return {"error": response.text}

        except Exception as e:
            logger.error(f"Failed to import saved objects: {e}")
            return {"error": str(e)}

    async def export_saved_objects(
        self,
        types: list[str] | None = None,
        include_references: bool = True,
    ) -> bytes:
        """Export saved objects to NDJSON format.

        Args:
            types: Object types to export (e.g., ["dashboard", "visualization"]).
            include_references: Include referenced objects.

        Returns:
            NDJSON content as bytes.
        """
        url = self._url("/api/saved_objects/_export")

        export_types = types or ["dashboard", "visualization", "index-pattern", "search"]

        body = {
            "type": export_types,
            "includeReferencesDeep": include_references,
        }

        try:
            async with httpx.AsyncClient(timeout=30) as client:
                response = await client.post(
                    url,
                    headers=self._headers,
                    json=body,
                )

                if response.status_code == 200:
                    return bytes(response.content)

                logger.error(f"Export failed: {response.status_code}")
                return b""

        except Exception as e:
            logger.error(f"Failed to export saved objects: {e}")
            return b""

    async def create_data_view(
        self,
        name: str,
        index_pattern: str,
        time_field: str = "published",
        data_view_id: str = DATA_VIEW_ID,
    ) -> dict[str, Any]:
        """Create a Kibana data view (index pattern).

        Args:
            name: Data view name.
            index_pattern: Elasticsearch index pattern.
            time_field: Time field for time-based filtering.
            data_view_id: Explicit ID for the data view.

        Returns:
            Created data view info.
        """
        # Runtime field script for CVSS version classification
        cvss_version_script = """
if (doc.containsKey('cvssV4BaseScore') && doc['cvssV4BaseScore'].size() > 0) {
    emit('CVSS 4.0');
} else if (doc.containsKey('cvssV3Version') && doc['cvssV3Version'].size() > 0) {
    def v = doc['cvssV3Version'].value;
    if (v == '3.1') { emit('CVSS 3.1'); }
    else if (v == '3.0') { emit('CVSS 3.0'); }
    else { emit('CVSS 3.x'); }
} else if (doc.containsKey('baseScore') && doc['baseScore'].size() > 0) {
    emit('CVSS 2.0');
} else {
    emit('Unscored');
}
""".strip()

        body = {
            "data_view": {
                "id": data_view_id,
                "title": index_pattern,
                "name": name,
                "timeFieldName": time_field,
                "runtimeFieldMap": {
                    "cvssVersion": {
                        "type": "keyword",
                        "script": {"source": cvss_version_script},
                    }
                },
            }
        }

        logger.info(f"Creating data view '{name}' (id={data_view_id}) for index '{index_pattern}'")

        try:
            async with httpx.AsyncClient(timeout=10) as client:
                # First try to delete existing data view if it exists
                delete_url = self._url(f"/api/data_views/data_view/{data_view_id}")
                await client.delete(delete_url, headers=self._headers)

                # Create data view with explicit ID
                url = self._url("/api/data_views/data_view")
                response = await client.post(
                    url,
                    headers=self._headers,
                    json=body,
                )

                if response.status_code in (200, 201):
                    result: dict[str, Any] = response.json()
                    logger.info(f"Data view created: {result.get('data_view', {}).get('id')}")
                    return result

                logger.error(
                    f"Failed to create data view: {response.status_code} - {response.text}"
                )
                return {"error": response.text}

        except Exception as e:
            logger.error(f"Failed to create data view: {e}")
            return {"error": str(e)}

    async def get_dashboard_url(self, dashboard_id: str) -> str:
        """Get the URL for a dashboard.

        Args:
            dashboard_id: Dashboard ID.

        Returns:
            Dashboard URL, on KIBANA_PUBLIC_URL when that is set.
        """
        return self._url(f"/app/dashboards#/view/{dashboard_id}", base=self.public_url)

    async def set_default_dashboard(self, dashboard_id: str) -> bool:
        """Set a dashboard as the default landing page.

        Args:
            dashboard_id: Dashboard ID to set as default.

        Returns:
            True if successful.
        """
        if await self._update_config(
            {"defaultRoute": f"/app/dashboards#/view/{dashboard_id}"},
            "default dashboard",
        ):
            logger.info(f"Default dashboard set to {dashboard_id}")
            return True
        return False

    async def setup_cvelk_dashboard(self, dashboard_path: str | Path) -> dict[str, Any]:
        """Set up the CVElk dashboard and data view.

        This method:
        1. Creates the data view with proper ID, time field, and runtime fields
        2. Sets dark theme
        3. Imports the dashboard from NDJSON

        Args:
            dashboard_path: Path to dashboard NDJSON file.

        Returns:
            Setup result, including ``dashboard_url`` when the import succeeded.
        """
        result: dict[str, Any] = {}
        data_view_id = self._object_id(DATA_VIEW_ID)
        dashboard_id = self._object_id(DASHBOARD_ID)

        # Step 1: Create data view with explicit ID that matches the dashboard
        # This includes the runtime field for cvssVersion
        dv_result = await self.create_data_view(
            name="CVEs",
            index_pattern=self.settings.elasticsearch.index_name,
            time_field="published",
            data_view_id=data_view_id,
        )
        result["data_view"] = dv_result

        if "error" in dv_result:
            logger.error(f"Failed to create data view: {dv_result['error']}")
            return result

        # Step 2: Set dark theme
        theme_result = await self.set_dark_theme()
        result["dark_theme"] = theme_result

        # Step 3: Import dashboard from NDJSON
        import_result = await self.import_saved_objects(
            dashboard_path,
            id_replacements={DATA_VIEW_ID: data_view_id, DASHBOARD_ID: dashboard_id},
        )
        result["import"] = import_result

        # Extract dashboard ID and set URL
        if "successResults" in import_result:
            for obj in import_result["successResults"]:
                if obj.get("type") == "dashboard":
                    imported_id = obj.get("destinationId") or obj.get("id")
                    result["dashboard_url"] = await self.get_dashboard_url(imported_id)
                    await self.set_default_dashboard(imported_id)
                    break
        elif import_result.get("successCount", 0) > 0:
            # Dashboard was imported but no successResults (overwrite case)
            result["dashboard_url"] = await self.get_dashboard_url(dashboard_id)
            await self.set_default_dashboard(dashboard_id)

        return result
