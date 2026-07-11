"""Tests for Product Security lifecycle state transitions and verification."""

import pytest

from security_control_plane.product_security.lifecycle.state_machine import (
    InvalidLifecycleTransitionError,
    MissingClosureEvidenceError,
    MissingVerificationEvidenceError,
    can_transition,
    transition_finding,
)
from security_control_plane.product_security.lifecycle.verification import (
    has_verification_evidence,
    mark_verification_failed,
    mark_verification_passed,
)
from security_control_plane.product_security.models.finding import ProductSecurityFinding


def _finding(status: str = "detected", verification_status: str = "not_started") -> ProductSecurityFinding:
    return ProductSecurityFinding.model_validate(
        {
            "finding_id": "APPSEC-LIFE-001",
            "source_tool": "semgrep",
            "tool_category": "SAST",
            "finding_type": "broken_access_control",
            "security_domain": "Application Security",
            "title": "Lifecycle test finding",
            "scanner_severity": "High",
            "normalised_severity": "High",
            "internet_exposure": True,
            "risk_score": 80,
            "priority": "P1",
            "application": "customer-identity-portal",
            "service": "profile-service",
            "repository": "customer-identity-portal",
            "branch": "main",
            "environment": "test",
            "squad": "identity-platform",
            "technical_owner": "identity-tech-owner@example.invalid",
            "risk_owner": "identity-risk-owner@example.invalid",
            "remediation_owner": "identity-platform",
            "lifecycle_status": status,
            "verification_status": verification_status,
        }
    )


def test_detected_cannot_move_directly_to_closed() -> None:
    with pytest.raises(InvalidLifecycleTransitionError, match="detected to closed"):
        transition_finding(_finding("detected"), "closed", closure_evidence="closure ticket")


def test_allowed_forward_lifecycle_transitions() -> None:
    finding = _finding("detected")

    finding = transition_finding(finding, "validated")
    assert finding.lifecycle_status == "validated"

    finding = transition_finding(finding, "triaged")
    assert finding.lifecycle_status == "triaged"

    finding = transition_finding(finding, "assigned")
    assert finding.lifecycle_status == "assigned"

    finding = transition_finding(finding, "in_remediation")
    assert finding.lifecycle_status == "in_remediation"

    finding = transition_finding(finding, "resolved")
    assert finding.lifecycle_status == "resolved"


def test_resolved_cannot_move_to_closed_without_verification_evidence() -> None:
    with pytest.raises(MissingVerificationEvidenceError):
        transition_finding(_finding("resolved"), "closed", closure_evidence="closure ticket")


def test_resolved_can_move_to_verified_with_verification_evidence() -> None:
    finding = transition_finding(
        _finding("resolved"),
        "verified",
        verification_evidence="scanner rerun passed",
    )

    assert finding.lifecycle_status == "verified"
    assert finding.verification_status == "passed"
    assert finding.closure_evidence == "scanner rerun passed"
    assert has_verification_evidence(finding)


def test_verified_can_move_to_closed_with_closure_evidence() -> None:
    verified = transition_finding(
        _finding("resolved"),
        "verified",
        verification_evidence="scanner rerun passed",
    )

    closed = transition_finding(verified, "closed", closure_evidence="release evidence attached")

    assert closed.lifecycle_status == "closed"
    assert closed.closure_evidence == "release evidence attached"


def test_verified_cannot_close_without_closure_evidence() -> None:
    verified = transition_finding(
        _finding("resolved"),
        "verified",
        verification_evidence="scanner rerun passed",
    )

    with pytest.raises(MissingClosureEvidenceError):
        transition_finding(verified, "closed")


def test_closed_can_be_reopened_to_assigned_or_in_remediation() -> None:
    closed = _finding("closed", verification_status="passed").model_copy(
        update={"closure_evidence": "closed evidence"}
    )

    assert transition_finding(closed, "assigned").lifecycle_status == "assigned"
    assert transition_finding(closed, "in_remediation").lifecycle_status == "in_remediation"


def test_failed_verification_can_support_reopening() -> None:
    failed = mark_verification_failed(_finding("verified"), "regression test failed")

    reopened = transition_finding(failed, "in_remediation")

    assert failed.verification_status == "failed"
    assert reopened.lifecycle_status == "in_remediation"


def test_mark_verification_passed_sets_status_and_records_evidence() -> None:
    verified = mark_verification_passed(_finding("resolved"), "scanner rerun passed")

    assert verified.verification_status == "passed"
    assert verified.closure_evidence == "scanner rerun passed"
    assert has_verification_evidence(verified)


def test_mark_verification_failed_sets_status_and_records_evidence() -> None:
    failed = mark_verification_failed(_finding("resolved"), "scanner rerun failed")

    assert failed.verification_status == "failed"
    assert failed.closure_evidence == "scanner rerun failed"
    assert has_verification_evidence(failed)


def test_transition_functions_do_not_mutate_original_finding() -> None:
    original = _finding("detected")

    updated = transition_finding(original, "validated")

    assert original.lifecycle_status == "detected"
    assert updated.lifecycle_status == "validated"


def test_can_transition_helper() -> None:
    assert can_transition("detected", "validated")
    assert not can_transition("detected", "closed")

    with pytest.raises(MissingVerificationEvidenceError):
        transition_finding(_finding("resolved"), "verified")
