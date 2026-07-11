"""Lifecycle state machine for Product Security findings."""

from security_control_plane.product_security.exceptions.exception_manager import (
    apply_exception_to_finding,
)
from security_control_plane.product_security.lifecycle.verification import (
    has_verification_evidence,
    mark_verification_passed,
)
from security_control_plane.product_security.models.exception import ProductSecurityException
from security_control_plane.product_security.models.finding import ProductSecurityFinding


class InvalidLifecycleTransitionError(ValueError):
    """Raised when a lifecycle transition is not allowed."""


class MissingVerificationEvidenceError(ValueError):
    """Raised when verification evidence is required but missing."""


class MissingSecurityExceptionError(ValueError):
    """Raised when risk acceptance requires a valid exception."""


class MissingClosureEvidenceError(ValueError):
    """Raised when closure evidence is required but missing."""


ALLOWED_TRANSITIONS = {
    "detected": {"validated"},
    "validated": {"triaged"},
    "triaged": {"assigned", "risk_accepted"},
    "assigned": {"in_remediation", "risk_accepted"},
    "in_remediation": {"resolved", "risk_accepted"},
    "resolved": {"verified", "closed", "assigned", "in_remediation"},
    "verified": {"closed", "assigned", "in_remediation"},
    "closed": {"assigned", "in_remediation"},
    "risk_accepted": {"assigned", "in_remediation"},
}


def can_transition(current_status: str, target_status: str) -> bool:
    """Return whether a lifecycle transition is structurally allowed."""

    return target_status in ALLOWED_TRANSITIONS.get(current_status, set())


def validate_transition(
    finding: ProductSecurityFinding,
    target_status: str,
    exception: ProductSecurityException | None = None,
    closure_evidence: str | None = None,
    verification_evidence: str | None = None,
) -> None:
    """Validate transition rules for a Product Security finding."""

    if not can_transition(finding.lifecycle_status, target_status):
        raise InvalidLifecycleTransitionError(
            f"cannot transition from {finding.lifecycle_status} to {target_status}"
        )

    if target_status == "risk_accepted" and exception is None:
        raise MissingSecurityExceptionError(
            "risk acceptance requires a valid approved security exception"
        )

    if target_status == "verified" and not (
        verification_evidence or has_verification_evidence(finding)
    ):
        raise MissingVerificationEvidenceError(
            "verification evidence is required before marking a finding verified"
        )

    if target_status == "closed":
        if finding.lifecycle_status != "verified":
            raise MissingVerificationEvidenceError(
                "a finding must be verified before it can be closed"
            )
        if finding.verification_status != "passed" and not has_verification_evidence(finding):
            raise MissingVerificationEvidenceError(
                "passed verification evidence is required before closure"
            )
        if not closure_evidence:
            raise MissingClosureEvidenceError("closure evidence is required before closure")


def transition_finding(
    finding: ProductSecurityFinding,
    target_status: str,
    exception: ProductSecurityException | None = None,
    closure_evidence: str | None = None,
    verification_evidence: str | None = None,
) -> ProductSecurityFinding:
    """Return a copied finding transitioned to a target lifecycle status."""

    validate_transition(
        finding,
        target_status,
        exception=exception,
        closure_evidence=closure_evidence,
        verification_evidence=verification_evidence,
    )

    if target_status == "risk_accepted":
        if exception is None:
            raise MissingSecurityExceptionError(
                "risk acceptance requires a valid approved security exception"
            )
        return apply_exception_to_finding(finding, exception)

    if target_status == "verified":
        if verification_evidence:
            verified_finding = mark_verification_passed(finding, verification_evidence)
        else:
            verified_finding = finding
        return verified_finding.model_copy(update={"lifecycle_status": "verified"})

    if target_status == "closed":
        return finding.model_copy(
            update={
                "lifecycle_status": "closed",
                "closure_evidence": closure_evidence,
            }
        )

    return finding.model_copy(update={"lifecycle_status": target_status})
