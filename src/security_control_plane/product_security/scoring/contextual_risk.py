"""Contextual risk scoring for Product Security findings."""

from datetime import date

from security_control_plane.product_security.models.finding import ProductSecurityFinding
from security_control_plane.product_security.scoring.priority import assign_priority_from_score


SEVERITY_BASE_SCORES = {
    "Critical": 92,
    "High": 75,
    "Medium": 40,
    "Low": 25,
    "Info": 5,
}


def calculate_product_security_risk_score(
    finding: ProductSecurityFinding,
    as_of: date | None = None,
) -> int:
    """Calculate a transparent contextual risk score from 0 to 100."""

    score = SEVERITY_BASE_SCORES[finding.scanner_severity]
    score += _exploitability_modifier(finding.exploitability)
    score += 10 if finding.internet_exposure else 0
    score += _asset_criticality_modifier(finding.asset_criticality)
    score += _data_sensitivity_modifier(finding.data_sensitivity)
    score += _privilege_modifier(finding.privilege_required)
    score += _environment_modifier(finding.environment)
    score += _age_modifier(finding, as_of)
    score += _exception_modifier(finding)
    score += _mitigation_modifier(finding.existing_mitigations)
    return max(0, min(100, int(round(score))))


def normalise_product_security_severity(score: int | float) -> str:
    """Convert a contextual risk score into the shared severity bands."""

    if score >= 90:
        return "Critical"
    if score >= 70:
        return "High"
    if score >= 40:
        return "Medium"
    if score >= 10:
        return "Low"
    return "Info"


def apply_contextual_risk(
    findings: list[ProductSecurityFinding],
    as_of: date | None = None,
) -> list[ProductSecurityFinding]:
    """Return copies of findings with contextual score, severity, and priority applied."""

    enriched_findings = []
    for finding in findings:
        risk_score = calculate_product_security_risk_score(finding, as_of=as_of)
        enriched_findings.append(
            finding.model_copy(
                update={
                    "risk_score": risk_score,
                    "normalised_severity": normalise_product_security_severity(risk_score),
                    "priority": assign_priority_from_score(risk_score),
                }
            )
        )
    return enriched_findings


def _exploitability_modifier(exploitability: str | None) -> int:
    value = _normalise(exploitability)
    if value in {"active", "exploited", "likely"}:
        return 10
    if value in {"proof of concept", "poc"}:
        return 7
    if value in {"theoretical"}:
        return 0
    return 0


def _asset_criticality_modifier(asset_criticality: str | None) -> int:
    value = _normalise(asset_criticality)
    if value == "critical":
        return 12
    if value == "high":
        return 8
    if value == "medium":
        return 3
    return 0


def _data_sensitivity_modifier(data_sensitivity: str | None) -> int:
    value = _normalise(data_sensitivity)
    if value == "restricted":
        return 10
    if value == "confidential":
        return 7
    if value == "internal":
        return 2
    return 0


def _privilege_modifier(privilege_required: str | None) -> int:
    value = _normalise(privilege_required)
    if value == "none":
        return 5
    if value == "low":
        return 3
    if value == "high":
        return -3
    return 0


def _environment_modifier(environment: str | None) -> int:
    value = _normalise(environment)
    if value in {"production", "prod"}:
        return 8
    if value in {"staging", "preprod", "pre-production"}:
        return -2
    if value in {"dev", "development", "test", "local"}:
        return -5
    return 0


def _age_modifier(finding: ProductSecurityFinding, as_of: date | None) -> int:
    if as_of is None or finding.first_detected is None:
        return 0

    age_days = (as_of - finding.first_detected).days
    if age_days >= 90:
        return 8
    if age_days >= 30:
        return 4
    return 0


def _exception_modifier(finding: ProductSecurityFinding) -> int:
    if finding.exception_id and finding.residual_risk:
        residual_risk = _normalise(finding.residual_risk)
        if residual_risk == "low":
            return -10
        if residual_risk == "medium":
            return -5
    return 0


def _mitigation_modifier(existing_mitigations: str | None) -> int:
    value = _normalise(existing_mitigations)
    if not value:
        return 0
    if any(term in value for term in ("strong", "compensating", "waf", "restricted")):
        return -10
    return -4


def _normalise(value: str | None) -> str:
    if value is None:
        return ""
    return " ".join(str(value).strip().lower().split())
