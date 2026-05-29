"""Tests for risk scoring."""

import pytest

from security_control_plane.models.finding import UnifiedFinding
from security_control_plane.scoring.risk_scorer import build_risk_summary, risk_rating_for_score


def _finding(
    finding_id: str,
    severity: str,
    risk_score: int,
    status: str = "Open",
    source_domain: str = "SaaS Security",
    source_repo: str = "saas-security-posture-monitor",
    category: str = "administrative_access",
    owner: str = "security-owner",
    control_id: str | None = "SCP-SaaS-001",
) -> UnifiedFinding:
    return UnifiedFinding.model_validate(
        {
            "finding_id": finding_id,
            "source": "test_source",
            "source_repo": source_repo,
            "source_system": "Test System",
            "source_domain": source_domain,
            "title": f"Finding {finding_id}",
            "severity": severity,
            "status": status,
            "risk_score": risk_score,
            "category": category,
            "owner": owner,
            "control_id": control_id,
        }
    )


def test_risk_summary_calculates_counts_and_average() -> None:
    findings = [
        _finding("F-1", "Critical", 95),
        _finding("F-2", "High", 75),
        _finding("F-3", "Medium", 50),
        _finding("F-4", "Low", 20, status="Remediated"),
        _finding("F-5", "Info", 5),
    ]

    summary = build_risk_summary(findings)

    assert summary["total_findings"] == 5
    assert summary["open_findings"] == 4
    assert summary["critical_findings"] == 1
    assert summary["high_findings"] == 1
    assert summary["medium_findings"] == 1
    assert summary["low_findings"] == 1
    assert summary["info_findings"] == 1
    assert summary["average_risk_score"] == 49.0
    assert summary["risk_rating"] == "Medium"


@pytest.mark.parametrize(
    ("score", "expected_rating"),
    [
        (95, "Critical"),
        (90, "Critical"),
        (89, "High"),
        (70, "High"),
        (69, "Medium"),
        (40, "Medium"),
        (39, "Low"),
        (10, "Low"),
        (9, "Info"),
        (0, "Info"),
    ],
)
def test_risk_rating_bands(score: int, expected_rating: str) -> None:
    assert risk_rating_for_score(score) == expected_rating


def test_risk_summary_groups_by_requested_dimensions() -> None:
    findings = [
        _finding("F-1", "High", 80, source_domain="SaaS Security", owner="owner-a"),
        _finding(
            "F-2",
            "Medium",
            40,
            source_domain="Data Platform Security",
            source_repo="snowflake-data-platform-security-monitor",
            category="data_platform_monitoring",
            owner="owner-b",
            control_id="SCP-DATA-001",
        ),
    ]

    summary = build_risk_summary(findings)

    assert summary["risk_by_source_domain"]["SaaS Security"]["average_risk_score"] == 80.0
    assert summary["risk_by_source_repo"]["snowflake-data-platform-security-monitor"][
        "total_findings"
    ] == 1
    assert summary["risk_by_category"]["data_platform_monitoring"]["risk_rating"] == "Medium"
    assert summary["risk_by_remediation_owner"]["owner-a"]["total_findings"] == 1
    assert summary["risk_by_compliance_control"]["SCP-DATA-001"]["average_risk_score"] == 40.0
