"""Verification helpers for Product Security findings."""

from security_control_plane.product_security.models.finding import ProductSecurityFinding


def has_verification_evidence(finding: ProductSecurityFinding) -> bool:
    """Return whether a finding has verification evidence recorded."""

    return bool(finding.closure_evidence and finding.closure_evidence.strip())


def mark_verification_passed(
    finding: ProductSecurityFinding,
    evidence: str,
) -> ProductSecurityFinding:
    """Return a copy of a finding marked as verification passed."""

    _validate_evidence(evidence)
    return finding.model_copy(
        update={
            "verification_status": "passed",
            "closure_evidence": evidence,
        }
    )


def mark_verification_failed(
    finding: ProductSecurityFinding,
    evidence: str,
) -> ProductSecurityFinding:
    """Return a copy of a finding marked as verification failed."""

    _validate_evidence(evidence)
    return finding.model_copy(
        update={
            "verification_status": "failed",
            "closure_evidence": evidence,
        }
    )


def _validate_evidence(evidence: str) -> None:
    if not evidence or not evidence.strip():
        raise ValueError("verification evidence must not be blank")

