"""Tests for compliance control mapping."""

from security_control_plane.compliance.control_mapper import (
    build_control_mapping_summary,
    identify_unmapped_findings,
)
from security_control_plane.models.finding import UnifiedFinding


def _finding(
    finding_id: str,
    risk_score: int,
    severity: str = "High",
    cis_control: str | None = "CIS-1.1",
    nist_category: str | None = "PR.AC",
    iso_domain: str | None = "Access Control",
) -> UnifiedFinding:
    return UnifiedFinding.model_validate(
        {
            "finding_id": finding_id,
            "source": "test_source",
            "source_repo": "test-repo",
            "source_system": "Test System",
            "source_domain": "SaaS Security",
            "title": f"Finding {finding_id}",
            "severity": severity,
            "status": "Open",
            "risk_score": risk_score,
            "cis_control": cis_control,
            "nist_category": nist_category,
            "iso_domain": iso_domain,
        }
    )


def test_control_mapping_summary_groups_by_framework_fields_and_severity() -> None:
    findings = [_finding("CTRL-001", 80), _finding("CTRL-002", 60)]

    summary = build_control_mapping_summary(findings)

    assert summary == [
        {
            "cis_control": "CIS-1.1",
            "nist_category": "PR.AC",
            "iso_domain": "Access Control",
            "severity": "High",
            "finding_count": 2,
            "average_risk_score": 70.0,
        }
    ]


def test_identify_unmapped_findings() -> None:
    mapped = _finding("CTRL-001", 80)
    unmapped = _finding("CTRL-002", 30, cis_control=None, nist_category=None, iso_domain=None)

    assert identify_unmapped_findings([mapped, unmapped]) == [unmapped]
