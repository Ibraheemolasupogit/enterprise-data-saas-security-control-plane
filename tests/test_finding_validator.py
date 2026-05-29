"""Tests for finding validation."""

import pytest
from pydantic import ValidationError

from security_control_plane.validation.finding_validator import validate_finding


VALID_FINDING = {
    "finding_id": "FINDING-001",
    "source": "saas_posture",
    "source_repo": "saas-security-posture-monitor",
    "source_system": "SaaS Posture Findings",
    "source_domain": "SaaS Security",
    "title": "Valid finding",
    "severity": "High",
    "status": "Open",
    "risk_score": 50,
}


def test_validate_finding_accepts_valid_payload() -> None:
    finding = validate_finding(VALID_FINDING)

    assert finding.finding_id == "FINDING-001"
    assert finding.severity == "High"


@pytest.mark.parametrize("missing_field", ["finding_id", "source", "source_system", "title"])
def test_validate_finding_rejects_missing_required_fields(missing_field: str) -> None:
    payload = {**VALID_FINDING}
    payload.pop(missing_field)

    with pytest.raises(ValidationError):
        validate_finding(payload)


def test_validate_finding_rejects_invalid_severity() -> None:
    payload = {**VALID_FINDING, "severity": "Urgent"}

    with pytest.raises(ValidationError):
        validate_finding(payload)


def test_validate_finding_rejects_invalid_status() -> None:
    payload = {**VALID_FINDING, "status": "Deferred"}

    with pytest.raises(ValidationError):
        validate_finding(payload)


@pytest.mark.parametrize("risk_score", [-1, 101])
def test_validate_finding_rejects_risk_score_outside_range(risk_score: int) -> None:
    payload = {**VALID_FINDING, "risk_score": risk_score}

    with pytest.raises(ValidationError):
        validate_finding(payload)
