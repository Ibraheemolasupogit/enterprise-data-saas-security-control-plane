"""Tests for evidence scoring."""

from security_control_plane.models.finding import UnifiedFinding
from security_control_plane.scoring.evidence_scorer import calculate_evidence_completeness_score
from security_control_plane.validation.evidence_validator import missing_evidence_fields


def _finding(**overrides: object) -> UnifiedFinding:
    payload = {
        "finding_id": "EVID-001",
        "source": "test_source",
        "source_repo": "test-repo",
        "source_system": "Test System",
        "source_domain": "SaaS Security",
        "title": "Evidence test finding",
        "severity": "High",
        "status": "Open",
        "risk_score": 70,
        "evidence": "config-export.json",
        "resource_id": "resource-123",
        "recommendation": "Review and remove excessive access.",
        "control_id": "SCP-SaaS-001",
        "owner": "security-owner",
    }
    payload.update(overrides)
    return UnifiedFinding.model_validate(payload)


def test_evidence_completeness_scores_full_evidence_as_100() -> None:
    assert calculate_evidence_completeness_score(_finding()) == 100


def test_evidence_completeness_scores_missing_fields() -> None:
    finding = _finding(
        evidence="",
        evidence_status=None,
        resource_id="Unknown",
        recommendation="",
        control_id=None,
        owner="Unassigned",
    )

    assert calculate_evidence_completeness_score(finding) == 0
    assert missing_evidence_fields(finding) == [
        "evidence_exists",
        "resource_id_exists",
        "recommendation_exists",
        "control_mapping_exists",
        "remediation_owner_exists",
    ]


def test_evidence_status_counts_as_evidence_placeholder() -> None:
    finding = _finding(evidence=None, evidence_status="partial")

    assert calculate_evidence_completeness_score(finding) == 100
