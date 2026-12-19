"""ElasticsearchService against a real Elasticsearch."""

from typing import Any

import pytest

from cvelk.models.cve import CVE
from cvelk.services.elasticsearch_service import CVE_INDEX_MAPPING

pytestmark = pytest.mark.integration


def _field_types(properties: dict[str, Any], prefix: str = "") -> dict[str, str]:
    """Flatten a mapping's properties to {field path: type}."""
    types: dict[str, str] = {}
    for name, spec in properties.items():
        path = f"{prefix}{name}"
        if "properties" in spec:
            types.update(_field_types(spec["properties"], f"{path}."))
        else:
            types[path] = spec.get("type", "object")
    return types


def _mapped_fields(es) -> dict[str, str]:
    index = es.settings.elasticsearch.index_name
    mapping = es.client.indices.get_mapping(index=index)[index]["mappings"]
    return _field_types(mapping.get("properties", {}))


def _copy(cve: CVE, cve_id: str, **changes: Any) -> CVE:
    return cve.model_copy(update={"cve_id": cve_id, **changes})


def test_index_is_created_with_the_declared_mapping(es) -> None:
    """Every declared field gets its declared type."""
    es.ensure_index()

    assert _mapped_fields(es) == _field_types(CVE_INDEX_MAPPING["mappings"]["properties"])


def test_documents_only_use_declared_fields(es, full_cve) -> None:
    """A fully enriched CVE indexes cleanly and adds no dynamically mapped fields.

    A field missing from CVE_INDEX_MAPPING would get a dynamic type (often
    ``text``), which breaks aggregations and dashboard panels on it.
    """
    es.ensure_index()
    declared = _field_types(CVE_INDEX_MAPPING["mappings"]["properties"])

    assert es.bulk_index_cves([full_cve]) == (1, 0)

    assert _mapped_fields(es) == declared


def test_bulk_index_round_trip(es, full_cve) -> None:
    """Indexed documents can be read back, and re-indexing replaces them."""
    es.ensure_index()
    other = _copy(full_cve, "CVE-2024-20000", description="Another flaw.")

    assert es.bulk_index_cves([full_cve, other], chunk_size=1) == (2, 0)
    assert es.bulk_index_cves([full_cve]) == (1, 0)
    es.refresh()

    assert es.count() == 2
    doc = es.get_cve("CVE-2024-12345")
    assert doc is not None
    assert doc["cvssV3BaseScore"] == 9.8
    assert doc["cvssV4BaseScore"] == 9.3
    assert doc["baseScore"] == 9.3  # the newest CVSS version wins
    assert doc["primaryCwe"] == "CWE-79"
    assert doc["isKev"] is True
    assert doc["epssScore"] == pytest.approx(95.432)


def test_search_queries_used_by_the_cli(es, full_cve) -> None:
    """`cvelk search` finds CVEs by ID and by description text."""
    es.ensure_index()
    es.bulk_index_cves([full_cve, _copy(full_cve, "CVE-2024-20000", description="Unrelated.")])
    es.refresh()

    by_id = es.search_cves({"term": {"cveId": "CVE-2024-12345"}})
    by_text = es.search_cves(
        {"multi_match": {"query": "test vulnerability", "fields": ["description", "cveId"]}}
    )

    assert [doc["cveId"] for doc in by_id] == ["CVE-2024-12345"]
    assert [doc["cveId"] for doc in by_text] == ["CVE-2024-12345"]


def test_bulk_delete_skips_missing_ids(es, full_cve) -> None:
    """Deleting an ID that is not indexed is neither a success nor an error."""
    es.ensure_index()
    es.bulk_index_cves([full_cve])

    assert es.bulk_delete_cves(["CVE-2024-12345", "CVE-1999-0001"]) == (1, 0)
    es.refresh()
    assert es.count() == 0


def test_bulk_update_changes_only_given_fields(es, full_cve) -> None:
    """Partial updates keep the rest of the document and skip missing IDs."""
    es.ensure_index()
    es.bulk_index_cves([full_cve])

    updated, errors = es.bulk_update_cves(
        [("CVE-2024-12345", {"epssScore": 1.5}), ("CVE-1999-0001", {"epssScore": 2.0})]
    )

    assert (updated, errors) == (1, 0)
    doc = es.get_cve("CVE-2024-12345")
    assert doc is not None
    assert doc["epssScore"] == 1.5
    assert doc["description"] == full_cve.description


def test_clear_kev_except_clears_removed_entries(es, full_cve) -> None:
    """CVEs dropped from the KEV catalog lose their KEV fields; listed ones keep them."""
    es.ensure_index()
    removed = _copy(full_cve, "CVE-2024-20000")
    es.bulk_index_cves([full_cve, removed])
    es.refresh()

    assert es.clear_kev_except(["CVE-2024-12345"]) == 1

    kept = es.get_cve("CVE-2024-12345")
    cleared = es.get_cve("CVE-2024-20000")
    assert kept is not None and cleared is not None
    assert kept["isKev"] is True
    assert kept["kevDueDate"] is not None
    assert cleared["isKev"] is False
    assert cleared["kevDateAdded"] is None
    assert cleared["kevDueDate"] is None
    assert cleared["kevRansomwareUse"] is False
