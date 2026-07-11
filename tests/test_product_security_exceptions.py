"""Tests for Product Security exception management."""

from datetime import date

import pytest

from security_control_plane.product_security.exceptions.exception_manager import (
    InvalidProductSecurityExceptionError,
    apply_exception_to_finding,
    is_exception_active,
    is_exception_expired,
    list_expired_exceptions,
    validate_exception_for_risk_acceptance,
)
from security_control_plane.product_security.lifecycle.state_machine import (
    MissingSecurityExceptionError,
    transition_finding,
)
from security_control_plane.product_security.models.exception import ProductSecurityException
from security_control_plane.product_security.models.finding import ProductSecurityFinding


def _finding() -> ProductSecurityFinding:
    return ProductSecurityFinding.model_validate(
        {
            "finding_id": "APPSEC-EXC-001",
            "source_tool": "semgrep",
            "tool_category": "SAST",
            "finding_type": "broken_access_control",
            "security_domain": "Application Security",
            "title": "Exception test finding",
            "scanner_severity": "Medium",
            "normalised_severity": "Medium",
            "internet_exposure": True,
            "risk_score": 55,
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
            "lifecycle_status": "assigned",
            "verification_status": "not_started",
        }
    )


def _exception(
    status: str = "approved",
    expiry_date: str = "2026-10-01",
    approver: str | None = "security-approver@example.invalid",
) -> ProductSecurityException:
    return ProductSecurityException.model_validate(
        {
            "exception_id": "PSE-001",
            "finding_id": "APPSEC-EXC-001",
            "business_justification": "Synthetic launch constraint.",
            "technical_mitigation": "Compensating monitoring and restricted rollout.",
            "risk_owner": "identity-risk-owner@example.invalid",
            "approver": approver,
            "approval_date": "2026-07-01",
            "expiry_date": expiry_date,
            "review_date": "2026-09-15",
            "residual_risk": "Medium",
            "status": status,
        }
    )


def test_approved_non_expired_exception_is_active() -> None:
    exception = _exception()

    assert is_exception_active(exception, as_of=date(2026, 7, 15))
    assert not is_exception_expired(exception, as_of=date(2026, 7, 15))


def test_approved_expired_exception_is_expired() -> None:
    exception = _exception(expiry_date="2026-07-01")

    assert is_exception_expired(exception, as_of=date(2026, 7, 15))
    assert not is_exception_active(exception, as_of=date(2026, 7, 15))


@pytest.mark.parametrize("status", ["requested", "rejected", "revoked"])
def test_non_approved_exceptions_are_not_active(status: str) -> None:
    exception = _exception(status=status)

    assert not is_exception_active(exception, as_of=date(2026, 7, 15))


def test_risk_acceptance_requires_complete_exception_fields() -> None:
    exception = _exception(approver=None)

    with pytest.raises(InvalidProductSecurityExceptionError, match="approver"):
        validate_exception_for_risk_acceptance(exception, as_of=date(2026, 7, 15))


def test_expired_exception_cannot_be_applied_for_risk_acceptance() -> None:
    exception = _exception(expiry_date="2026-07-01")

    with pytest.raises(InvalidProductSecurityExceptionError, match="non-expired"):
        apply_exception_to_finding(_finding(), exception, as_of=date(2026, 7, 15))


def test_valid_exception_moves_finding_to_risk_accepted() -> None:
    exception = _exception()

    accepted = apply_exception_to_finding(_finding(), exception, as_of=date(2026, 7, 15))

    assert accepted.lifecycle_status == "risk_accepted"
    assert accepted.exception_id == "PSE-001"
    assert accepted.exception_expiry == date(2026, 10, 1)
    assert accepted.residual_risk == "Medium"
    assert accepted.verification_status == "not_started"


def test_transition_to_risk_accepted_requires_exception() -> None:
    with pytest.raises(MissingSecurityExceptionError):
        transition_finding(_finding(), "risk_accepted")


def test_transition_to_risk_accepted_accepts_valid_exception() -> None:
    accepted = transition_finding(_finding(), "risk_accepted", exception=_exception())

    assert accepted.lifecycle_status == "risk_accepted"
    assert accepted.exception_id == "PSE-001"


def test_expired_exceptions_are_listed_correctly() -> None:
    expired = _exception(status="approved", expiry_date="2026-07-01")
    active = _exception(expiry_date="2026-10-01")

    expired_list = list_expired_exceptions([expired, active], as_of=date(2026, 7, 15))

    assert expired_list == [expired]
    assert expired.status == "approved"


def test_applying_exception_does_not_mutate_original_finding() -> None:
    finding = _finding()

    accepted = apply_exception_to_finding(finding, _exception(), as_of=date(2026, 7, 15))

    assert finding.lifecycle_status == "assigned"
    assert finding.exception_id is None
    assert accepted.lifecycle_status == "risk_accepted"
