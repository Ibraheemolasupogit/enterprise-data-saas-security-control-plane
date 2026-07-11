"""Tests for threat-model mapping, coverage, and workflow integration."""

from datetime import date

import pytest

from security_control_plane.product_security.lifecycle.state_machine import (
    MissingVerificationEvidenceError,
    transition_finding,
)
from security_control_plane.product_security.models.finding import ProductSecurityFinding
from security_control_plane.product_security.models.threat_model import ThreatModelRisk
from security_control_plane.product_security.scoring.contextual_risk import apply_contextual_risk
from security_control_plane.product_security.scoring.sla import apply_product_security_sla
from security_control_plane.product_security.threat_model.coverage import (
    calculate_threat_model_control_coverage,
    calculate_threat_model_status_summary,
    find_risks_without_owners,
    find_risks_without_required_controls,
)
from security_control_plane.product_security.threat_model.mapper import (
    map_threat_model_risk_to_product_security_finding,
    map_threat_model_risks_to_findings,
)


def _risk(**overrides: object) -> ThreatModelRisk:
    payload = {
        "threat_id": "TM-MAP-001",
        "asset": "customer-profile-data",
        "data_flow": "browser to profile-service API",
        "trust_boundary": "public internet to application edge",
        "threat_category": "Spoofing",
        "threat_scenario": "Attacker attempts to access another user's profile.",
        "affected_component": "profile-service",
        "likelihood": "Medium",
        "impact": "High",
        "existing_controls": "Authentication",
        "required_controls": "Object-level authorisation",
        "residual_risk": "Medium",
        "owner": "identity-tech-owner@example.invalid",
        "squad": "identity-platform",
        "application": "customer-identity-portal",
        "service": "profile-service",
        "status": "open",
    }
    payload.update(overrides)
    return ThreatModelRisk.model_validate(payload)


def test_threat_model_risk_maps_to_product_security_finding() -> None:
    finding = map_threat_model_risk_to_product_security_finding(_risk())

    assert isinstance(finding, ProductSecurityFinding)
    assert finding.source_tool == "threat-model"
    assert finding.tool_category == "Threat Modelling"
    assert finding.finding_type == "threat_model_risk"
    assert finding.security_domain == "Product Security"


def test_secure_design_review_risk_maps_to_product_security_finding() -> None:
    finding = map_threat_model_risk_to_product_security_finding(
        _risk(threat_id="SDR-001", threat_category="Secure Design Review"),
        source_tool="secure-design-review",
    )

    assert finding.source_tool == "secure-design-review"
    assert finding.tool_category == "Secure Design Review"
    assert finding.finding_type == "secure_design_review_risk"


def test_owner_squad_application_service_are_preserved() -> None:
    finding = map_threat_model_risk_to_product_security_finding(_risk())

    assert finding.technical_owner == "identity-tech-owner@example.invalid"
    assert finding.risk_owner == "identity-tech-owner@example.invalid"
    assert finding.remediation_owner == "identity-tech-owner@example.invalid"
    assert finding.squad == "identity-platform"
    assert finding.application == "customer-identity-portal"
    assert finding.service == "profile-service"


def test_required_controls_become_remediation_guidance_and_threat_id_is_preserved() -> None:
    finding = map_threat_model_risk_to_product_security_finding(_risk())

    assert finding.remediation_guidance == "Object-level authorisation"
    assert finding.source_reference == "threat-model://offline/TM-MAP-001"


@pytest.mark.parametrize(
    ("likelihood", "impact", "expected_severity"),
    [
        ("High", "High", "Critical"),
        ("Medium", "High", "High"),
        ("Medium", "Medium", "Medium"),
        ("Low", "Medium", "Low"),
        ("Low", "Low", "Info"),
    ],
)
def test_likelihood_and_impact_influence_severity(
    likelihood: str,
    impact: str,
    expected_severity: str,
) -> None:
    finding = map_threat_model_risk_to_product_security_finding(
        _risk(likelihood=likelihood, impact=impact)
    )

    assert finding.scanner_severity == expected_severity
    assert finding.normalised_severity == expected_severity


def test_map_multiple_risks_to_findings() -> None:
    findings = map_threat_model_risks_to_findings([_risk(), _risk(threat_id="TM-MAP-002")])

    assert [finding.finding_id for finding in findings] == ["TM-MAP-001", "TM-MAP-002"]


def test_risks_without_required_controls_are_surfaced() -> None:
    missing = _risk(threat_id="TM-NO-CONTROL", required_controls=None)

    assert find_risks_without_required_controls([_risk(), missing]) == [missing]


def test_risks_without_owners_are_surfaced() -> None:
    missing = _risk(threat_id="TM-NO-OWNER", owner=None)

    assert find_risks_without_owners([_risk(), missing]) == [missing]


def test_control_coverage_is_calculated_deterministically() -> None:
    risks = [_risk(), _risk(threat_id="TM-NO-CONTROL", required_controls=None, owner=None)]

    coverage = calculate_threat_model_control_coverage(risks)

    assert coverage == {
        "total_risks": 2,
        "risks_with_required_controls": 1,
        "risks_with_owners": 1,
        "risks_with_open_residual_risk": 2,
        "required_controls_coverage_percent": 50.0,
        "owner_coverage_percent": 50.0,
    }


def test_status_and_threat_category_summary_is_calculated() -> None:
    summary = calculate_threat_model_status_summary(
        [
            _risk(status="open", threat_category="Spoofing"),
            _risk(threat_id="TM-2", status="triaged", threat_category="Tampering"),
            _risk(threat_id="TM-3", status="open", threat_category="Spoofing"),
        ]
    )

    assert summary == {
        "by_status": {"open": 2, "triaged": 1},
        "by_threat_category": {"Spoofing": 2, "Tampering": 1},
    }


def test_mapped_threat_model_risk_receives_contextual_risk_priority_and_sla() -> None:
    finding = map_threat_model_risk_to_product_security_finding(_risk())
    enriched = apply_contextual_risk([finding])[0]
    with_sla = apply_product_security_sla([enriched], base_date=date(2026, 7, 1))[0]

    assert with_sla.risk_score >= 70
    assert with_sla.priority == "P0"
    assert with_sla.due_date == date(2026, 7, 4)


def test_mapped_threat_model_risk_enters_lifecycle_workflow() -> None:
    finding = map_threat_model_risk_to_product_security_finding(_risk())

    remediation = transition_finding(finding, "in_remediation")
    resolved = transition_finding(remediation, "resolved")

    assert finding.lifecycle_status == "assigned"
    assert remediation.lifecycle_status == "in_remediation"
    assert resolved.lifecycle_status == "resolved"


def test_resolved_mapped_risk_cannot_close_without_verification_evidence() -> None:
    finding = map_threat_model_risk_to_product_security_finding(_risk())
    resolved = transition_finding(transition_finding(finding, "in_remediation"), "resolved")

    with pytest.raises(MissingVerificationEvidenceError):
        transition_finding(resolved, "closed", closure_evidence="closure evidence")
