"""Product Security priority assignment."""

from security_control_plane.product_security.models.finding import ProductSecurityFinding


def assign_priority_from_score(score: int | float) -> str:
    """Assign remediation priority from contextual risk score."""

    if score >= 90:
        return "P0"
    if score >= 70:
        return "P1"
    if score >= 40:
        return "P2"
    if score >= 10:
        return "P3"
    return "P4"


def assign_product_security_priority(finding: ProductSecurityFinding) -> str:
    """Assign priority for a finding using its current risk score."""

    return assign_priority_from_score(finding.risk_score)

