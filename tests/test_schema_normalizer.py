"""Tests for unified finding normalisation and offline routing."""

from pathlib import Path

from security_control_plane.ingestion.offline_loader import load_json_findings
from security_control_plane.ingestion.source_router import load_offline_sources
from security_control_plane.normalization.schema_normalizer import (
    normalise_finding,
    normalise_routed_findings,
)


ROOT = Path(__file__).resolve().parents[1]


def test_json_loader_reads_offline_findings() -> None:
    findings = load_json_findings(ROOT / "data/input/saas_findings.json")

    assert len(findings) == 1
    assert findings[0]["source_finding_id"] == "SAAS-001"


def test_source_router_loads_configured_offline_sources() -> None:
    routed = load_offline_sources(ROOT / "config/settings.yaml")

    assert set(routed) == {"saas_posture", "snowflake_security", "iam_governance"}
    assert routed["snowflake_security"][0]["source_finding_id"] == "SNOW-001"


def test_schema_normalisation_creates_unified_finding() -> None:
    raw = load_json_findings(ROOT / "data/input/iam_findings.json")[0]

    finding = normalise_finding(raw)

    assert finding.finding_id == "IAM-001"
    assert finding.source == "iam_governance"
    assert finding.severity == "High"
    assert finding.status == "Open"
    assert finding.risk_score == 0
    assert finding.raw_finding == raw


def test_source_metadata_is_inferred_when_missing() -> None:
    raw = {
        "source_finding_id": "SAAS-INFER-001",
        "source": "saas_posture",
        "severity": "medium",
        "title": "Missing source metadata",
    }

    finding = normalise_finding(raw)

    assert finding.source_repo == "saas-security-posture-monitor"
    assert finding.source_system == "SaaS Posture Findings"
    assert finding.source_domain == "SaaS Security"


def test_existing_source_metadata_is_preserved() -> None:
    raw = {
        "source_finding_id": "SNOW-PRESERVE-001",
        "source": "snowflake_security",
        "source_repo": "custom-repo",
        "source_system": "custom-system",
        "source_domain": "Custom Domain",
        "severity": "low",
        "title": "Provided metadata",
    }

    finding = normalise_finding(raw)

    assert finding.source_repo == "custom-repo"
    assert finding.source_system == "custom-system"
    assert finding.source_domain == "Custom Domain"


def test_routed_findings_are_normalised() -> None:
    routed = load_offline_sources(ROOT / "config/settings.yaml")

    findings = normalise_routed_findings(routed)

    assert [finding.finding_id for finding in findings] == ["SAAS-001", "SNOW-001", "IAM-001"]
