"""Tests for SSVC decision points from CVE V5 records."""

from cvelk.models.cve import CVE, SSVC


def _v5_record(cna=None, adp=None):
    """Build a minimal published CVE JSON 5.x record."""
    return {
        "cveMetadata": {
            "cveId": "CVE-2024-0001",
            "state": "PUBLISHED",
            "assignerShortName": "example",
            "datePublished": "2024-01-15T10:30:00.000Z",
            "dateUpdated": "2024-02-01T08:00:00.000Z",
        },
        "containers": {"cna": cna or {}, "adp": adp or []},
    }


def _ssvc_metric(role="CISA Coordinator", exploitation="none", automatable="no", impact="partial"):
    """An SSVC metric as CISA's ADP container publishes it."""
    return {
        "other": {
            "type": "ssvc",
            "content": {
                "timestamp": "2025-03-19T20:16:53.538862Z",
                "id": "CVE-2024-0001",
                "options": [
                    {"Exploitation": exploitation},
                    {"Automatable": automatable},
                    {"Technical Impact": impact},
                ],
                "role": role,
                "version": "2.0.3",
            },
        }
    }


class TestSSVC:
    """SSVC decision points from CVE V5 records."""

    def test_cisa_adp_ssvc(self) -> None:
        """CISA's decision points are parsed and indexed."""
        record = _v5_record(
            cna={"descriptions": [{"lang": "en", "value": "x"}]},
            adp=[{"metrics": [_ssvc_metric(exploitation="PoC", automatable="Yes")]}],
        )

        cve = CVE.from_cve_v5(record)

        assert cve.ssvc is not None
        assert (cve.ssvc.exploitation, cve.ssvc.automatable, cve.ssvc.technical_impact) == (
            "poc",
            "yes",
            "partial",
        )
        doc = cve.to_elasticsearch_doc()
        assert doc["ssvcExploitation"] == "poc"
        assert doc["ssvcAutomatable"] == "yes"
        assert doc["ssvcTechnicalImpact"] == "partial"
        assert doc["ssvcRole"] == "CISA Coordinator"
        assert doc["ssvcVersion"] == "2.0.3"
        assert doc["ssvcTimestamp"].startswith("2025-03-19T20:16:53")

    def test_cisa_preferred_over_cna(self) -> None:
        """When the CNA also publishes SSVC, CISA's decision is used."""
        record = _v5_record(
            cna={"metrics": [_ssvc_metric(role="CNA", exploitation="active")]},
            adp=[{"metrics": [_ssvc_metric(exploitation="none")]}],
        )

        cve = CVE.from_cve_v5(record)

        assert cve.ssvc is not None
        assert cve.ssvc.exploitation == "none"
        assert cve.ssvc.role == "CISA Coordinator"

    def test_cna_ssvc_used_without_cisa(self) -> None:
        """A CNA's SSVC decision is used when CISA has none."""
        record = _v5_record(cna={"metrics": [_ssvc_metric(role="CNA", exploitation="active")]})

        cve = CVE.from_cve_v5(record)

        assert cve.ssvc is not None
        assert cve.ssvc.exploitation == "active"

    def test_no_ssvc(self) -> None:
        """Without SSVC data every SSVC field is null, so stale values are cleared."""
        cve = CVE.from_cve_v5(_v5_record(cna={"descriptions": [{"lang": "en", "value": "x"}]}))

        assert cve.ssvc is None
        doc = cve.to_elasticsearch_doc()
        assert {key: value for key, value in doc.items() if key.startswith("ssvc")} == {
            "ssvcExploitation": None,
            "ssvcAutomatable": None,
            "ssvcTechnicalImpact": None,
            "ssvcRole": None,
            "ssvcVersion": None,
            "ssvcTimestamp": None,
        }

    def test_malformed_content_is_ignored(self) -> None:
        """Unknown decision points, bad values and bad timestamps do not break parsing."""
        content = {
            "options": [{"Mission Impact": "high"}, "bogus", {"Exploitation": ""}],
            "timestamp": "not a date",
        }
        assert SSVC.from_v5_content(content) is None

        content["options"].append({" technical impact ": " Total "})
        ssvc = SSVC.from_v5_content(content)
        assert ssvc is not None
        assert ssvc.technical_impact == "total"
        assert ssvc.exploitation is None
        assert ssvc.timestamp is None
