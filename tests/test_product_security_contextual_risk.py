"""Tests for Product Security contextual risk, priority, and SLA assignment."""

from datetime import date

from security_control_plane.product_security.models.finding import ProductSecurityFinding
from security_control_plane.product_security.scoring.contextual_risk import (
    apply_contextual_risk,
    calculate_product_security_risk_score,
    normalise_product_security_severity,
)
from security_control_plane.product_security.scoring.priority import (
    assign_priority_from_score,
    assign_product_security_priority,
)
from security_control_plane.product_security.scoring.sla import (
    apply_product_security_sla,
    assign_product_security_due_date,
    get_product_security_sla_days,
)


def _finding(**overrides: object) -> ProductSecurityFinding:
    payload = {
        "finding_id": "APPSEC-RISK-001",
        "source_tool": "semgrep",
        "tool_category": "SAST",
        "finding_type": "broken_access_control",
        "security_domain": "Application Security",
        "title": "Contextual risk finding",
        "scanner_severity": "Medium",
        "normalised_severity": "Medium",
        "confidence": "High",
        "exploitability": "Unknown",
        "internet_exposure": False,
        "asset_criticality": "Medium",
        "data_sensitivity": "Internal",
        "privilege_required": "High",
        "existing_mitigations": None,
        "risk_score": 50,
        "priority": "P2",
        "application": "customer-identity-portal",
        "service": "profile-service",
        "repository": "customer-identity-portal",
        "branch": "main",
        "environment": "test",
        "squad": "identity-platform",
        "technical_owner": "identity-tech-owner@example.invalid",
        "risk_owner": "identity-risk-owner@example.invalid",
        "remediation_owner": "identity-platform",
        "lifecycle_status": "detected",
        "first_detected": "2026-07-01",
        "verification_status": "not_started",
    }
    payload.update(overrides)
    return ProductSecurityFinding.model_validate(payload)


def test_scanner_severity_alone_is_not_the_only_factor() -> None:
    low_context = _finding(internet_exposure=False, environment="test", privilege_required="High")
    high_context = _finding(
        internet_exposure=True,
        environment="production",
        privilege_required="None",
        data_sensitivity="Confidential",
        asset_criticality="High",
        exploitability="Likely",
    )

    assert calculate_product_security_risk_score(high_context) > calculate_product_security_risk_score(
        low_context
    )


def test_medium_scanner_severity_can_become_high_due_to_context() -> None:
    finding = _finding(
        scanner_severity="Medium",
        internet_exposure=True,
        environment="production",
        data_sensitivity="Confidential",
        asset_criticality="High",
        privilege_required="None",
        exploitability="Likely",
    )

    score = calculate_product_security_risk_score(finding)

    assert score >= 70
    assert normalise_product_security_severity(score) == "High"


def test_high_severity_can_be_reduced_when_non_production_and_mitigated() -> None:
    finding = _finding(
        scanner_severity="High",
        internet_exposure=False,
        environment="test",
        data_sensitivity="Internal",
        asset_criticality="Medium",
        privilege_required="High",
        existing_mitigations="Strong compensating control restricts access",
    )

    score = calculate_product_security_risk_score(finding)

    assert score < 70
    assert normalise_product_security_severity(score) == "Medium"


def test_risk_score_is_always_within_zero_to_one_hundred() -> None:
    critical = _finding(
        scanner_severity="Critical",
        internet_exposure=True,
        environment="production",
        data_sensitivity="Restricted",
        asset_criticality="Critical",
        privilege_required="None",
        exploitability="Likely",
    )
    low = _finding(
        scanner_severity="Info",
        internet_exposure=False,
        environment="test",
        data_sensitivity="Public",
        asset_criticality="Low",
        privilege_required="High",
        existing_mitigations="Strong compensating control",
    )

    assert calculate_product_security_risk_score(critical) == 100
    assert calculate_product_security_risk_score(low) == 0


def test_normalised_severity_and_priority_follow_risk_score() -> None:
    assert normalise_product_security_severity(95) == "Critical"
    assert normalise_product_security_severity(75) == "High"
    assert normalise_product_security_severity(50) == "Medium"
    assert normalise_product_security_severity(25) == "Low"
    assert normalise_product_security_severity(5) == "Info"

    assert assign_priority_from_score(95) == "P0"
    assert assign_priority_from_score(75) == "P1"
    assert assign_priority_from_score(50) == "P2"
    assert assign_priority_from_score(25) == "P3"
    assert assign_priority_from_score(5) == "P4"


def test_apply_contextual_risk_updates_finding_copies_consistently() -> None:
    finding = _finding(
        scanner_severity="Medium",
        internet_exposure=True,
        environment="production",
        data_sensitivity="Confidential",
        asset_criticality="High",
        privilege_required="None",
        exploitability="Likely",
    )

    enriched = apply_contextual_risk([finding])[0]

    assert finding.risk_score == 50
    assert enriched.risk_score >= 70
    assert enriched.normalised_severity == "High"
    assert enriched.priority == assign_product_security_priority(enriched)


def test_sla_days_for_priority_and_severity() -> None:
    assert get_product_security_sla_days("P0", "Critical") == 3
    assert get_product_security_sla_days("P1", "High") == 14
    assert get_product_security_sla_days("P2", "Medium") == 45
    assert get_product_security_sla_days("P3", "Low") == 90
    assert get_product_security_sla_days("P4", "Info") == 180


def test_due_date_is_deterministic_when_base_date_is_supplied() -> None:
    finding = _finding(priority="P1", normalised_severity="High")

    assert assign_product_security_due_date(finding, base_date=date(2026, 7, 1)) == date(
        2026, 7, 15
    )


def test_sla_assignment_updates_finding_fields_consistently() -> None:
    finding = _finding(priority="P2", normalised_severity="Medium")

    updated = apply_product_security_sla([finding], base_date=date(2026, 7, 1))[0]

    assert finding.due_date is None
    assert updated.remediation_sla_days == 45
    assert updated.due_date == date(2026, 8, 15)

