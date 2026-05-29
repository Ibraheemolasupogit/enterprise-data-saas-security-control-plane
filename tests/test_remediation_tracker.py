"""Tests for remediation tracker generation."""

from security_control_plane.models.finding import UnifiedFinding
from security_control_plane.remediation.remediation_tracker import build_remediation_tracker


def test_remediation_tracker_generation() -> None:
    finding = UnifiedFinding.model_validate(
        {
            "finding_id": "TRACK-001",
            "source": "test_source",
            "source_repo": "test-repo",
            "source_system": "Test System",
            "source_domain": "Identity Governance",
            "title": "Tracker finding",
            "severity": "High",
            "status": "Open",
            "risk_score": 72,
            "category": "privileged_access_review",
            "remediation_owner": "iam-owner",
            "due_date": "2026-06-20",
            "recommendation": "Complete access review evidence.",
        }
    )

    tracker = build_remediation_tracker([finding], today="2026-06-01")

    assert tracker == [
        {
            "finding_id": "TRACK-001",
            "title": "Tracker finding",
            "severity": "High",
            "risk_score": 72,
            "source_domain": "Identity Governance",
            "source_repo": "test-repo",
            "category": "privileged_access_review",
            "remediation_owner": "iam-owner",
            "status": "Open",
            "due_date": "2026-06-20",
            "sla_status": "Within SLA",
            "recommendation": "Complete access review evidence.",
        }
    ]
