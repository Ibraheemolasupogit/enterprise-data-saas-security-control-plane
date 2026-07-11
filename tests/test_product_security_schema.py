"""Tests for Product Security schema foundations."""

import json
from pathlib import Path

import pytest
from pydantic import ValidationError

from security_control_plane.product_security.models.exception import ProductSecurityException
from security_control_plane.product_security.models.finding import (
    ProductSecurityFinding,
    missing_ownership_fields,
)
from security_control_plane.product_security.models.threat_model import ThreatModelRisk


ROOT = Path(__file__).resolve().parents[1]


VALID_FINDING = {
    "finding_id": "APPSEC-TEST-001",
    "source_tool": "semgrep",
    "tool_category": "SAST",
    "finding_type": "broken_access_control",
    "security_domain": "Application Security",
    "title": "Synthetic product-security finding",
    "description": "Synthetic finding for schema validation.",
    "scanner_severity": "High",
    "normalised_severity": "High",
    "confidence": "High",
    "exploitability": "Likely",
    "internet_exposure": True,
    "asset_criticality": "High",
    "data_sensitivity": "Confidential",
    "privilege_required": "Low",
    "risk_score": 80,
    "priority": "P1",
    "application": "customer-identity-portal",
    "service": "profile-service",
    "repository": "customer-identity-portal",
    "branch": "main",
    "component": "api",
    "file": "services/profile/routes.py",
    "line": 42,
    "cwe": "CWE-639",
    "owasp_category": "A01:2021-Broken Access Control",
    "environment": "test",
    "product": "Customer Identity",
    "squad": "identity-platform",
    "security_champion": "alex.securitychampion@example.invalid",
    "technical_owner": "identity-tech-owner@example.invalid",
    "risk_owner": "identity-risk-owner@example.invalid",
    "remediation_owner": "identity-platform",
    "lifecycle_status": "detected",
    "first_detected": "2026-07-01",
    "last_detected": "2026-07-01",
    "due_date": "2026-07-15",
    "remediation_sla_days": 14,
    "remediation_guidance": "Add ownership checks.",
    "verification_status": "not_started",
    "source_reference": "semgrep://synthetic/APPSEC-TEST-001",
}


def test_valid_product_security_finding_creation() -> None:
    finding = ProductSecurityFinding.model_validate(VALID_FINDING)

    assert finding.finding_id == "APPSEC-TEST-001"
    assert finding.source_tool == "semgrep"
    assert finding.internet_exposure is True
    assert finding.line == 42


@pytest.mark.parametrize(
    ("field_name", "invalid_value"),
    [
        ("source_tool", "unknown-scanner"),
        ("tool_category", "Unknown Category"),
        ("scanner_severity", "Urgent"),
        ("normalised_severity", "Urgent"),
        ("lifecycle_status", "done"),
        ("priority", "P9"),
        ("verification_status", "unknown"),
    ],
)
def test_invalid_product_security_enums_rejected(field_name: str, invalid_value: str) -> None:
    payload = {**VALID_FINDING, field_name: invalid_value}

    with pytest.raises(ValidationError):
        ProductSecurityFinding.model_validate(payload)


@pytest.mark.parametrize("risk_score", [-1, 101])
def test_risk_score_bounds_rejected(risk_score: int) -> None:
    payload = {**VALID_FINDING, "risk_score": risk_score}

    with pytest.raises(ValidationError):
        ProductSecurityFinding.model_validate(payload)


def test_line_number_must_be_positive_when_present() -> None:
    payload = {**VALID_FINDING, "line": 0}

    with pytest.raises(ValidationError):
        ProductSecurityFinding.model_validate(payload)


def test_internet_exposure_must_be_boolean() -> None:
    payload = {**VALID_FINDING, "internet_exposure": "true"}

    with pytest.raises(ValidationError):
        ProductSecurityFinding.model_validate(payload)


def test_missing_owner_squad_application_is_surfaced_by_helper() -> None:
    payload = {
        **VALID_FINDING,
        "remediation_owner": "",
        "technical_owner": None,
        "risk_owner": None,
        "squad": "",
        "application": None,
    }
    finding = ProductSecurityFinding.model_validate(payload)

    assert missing_ownership_fields(finding) == [
        "remediation_owner",
        "technical_owner",
        "risk_owner",
        "squad",
        "application",
    ]
    assert finding.missing_ownership_fields() == missing_ownership_fields(finding)


def test_product_security_exception_valid_record() -> None:
    exception = ProductSecurityException.model_validate(
        {
            "exception_id": "PSE-001",
            "finding_id": "APPSEC-TEST-001",
            "business_justification": "Synthetic launch constraint.",
            "technical_mitigation": "Additional monitoring and restricted access.",
            "risk_owner": "identity-risk-owner@example.invalid",
            "approver": "security-approver@example.invalid",
            "approval_date": "2026-07-01",
            "expiry_date": "2026-10-01",
            "review_date": "2026-09-15",
            "residual_risk": "Medium",
            "status": "approved",
        }
    )

    assert exception.exception_id == "PSE-001"
    assert exception.status == "approved"


def test_invalid_exception_status_rejected() -> None:
    with pytest.raises(ValidationError):
        ProductSecurityException.model_validate(
            {
                "exception_id": "PSE-001",
                "finding_id": "APPSEC-TEST-001",
                "business_justification": "Synthetic launch constraint.",
                "technical_mitigation": "Additional monitoring.",
                "risk_owner": "identity-risk-owner@example.invalid",
                "expiry_date": "2026-10-01",
                "residual_risk": "Medium",
                "status": "invalid",
            }
        )


def test_threat_model_risk_valid_record() -> None:
    threat = ThreatModelRisk.model_validate(
        {
            "threat_id": "TM-TEST-001",
            "asset": "customer-profile-data",
            "data_flow": "browser to API",
            "trust_boundary": "public internet to application edge",
            "threat_category": "Spoofing",
            "threat_scenario": "Attacker changes an identifier to access another profile.",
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
    )

    assert threat.threat_id == "TM-TEST-001"
    assert threat.threat_category == "Spoofing"


@pytest.mark.parametrize(
    ("fixture_name", "model"),
    [
        ("sast_findings.json", ProductSecurityFinding),
        ("sca_findings.json", ProductSecurityFinding),
        ("secret_scan_findings.json", ProductSecurityFinding),
        ("iac_findings.json", ProductSecurityFinding),
        ("container_findings.json", ProductSecurityFinding),
        ("dast_findings.json", ProductSecurityFinding),
        ("api_security_findings.json", ProductSecurityFinding),
        ("threat_model_findings.json", ThreatModelRisk),
        ("secure_design_review_findings.json", ProductSecurityFinding),
    ],
)
def test_product_security_input_fixture_loadability(fixture_name: str, model: type) -> None:
    payload = json.loads((ROOT / "data/input" / fixture_name).read_text(encoding="utf-8"))

    assert payload
    assert [model.model_validate(item) for item in payload]
