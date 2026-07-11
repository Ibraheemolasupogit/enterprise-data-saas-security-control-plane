"""Map threat-model risks into ProductSecurityFinding records."""

from security_control_plane.product_security.models.finding import ProductSecurityFinding
from security_control_plane.product_security.models.threat_model import ThreatModelRisk


def map_threat_model_risk_to_product_security_finding(
    risk: ThreatModelRisk,
    source_tool: str = "threat-model",
) -> ProductSecurityFinding:
    """Map one ThreatModelRisk into the ProductSecurityFinding remediation workflow."""

    is_secure_design = source_tool == "secure-design-review"
    severity = _severity_from_likelihood_and_impact(risk.likelihood, risk.impact)
    return ProductSecurityFinding.model_validate(
        {
            "finding_id": risk.threat_id,
            "source_tool": source_tool,
            "tool_category": "Secure Design Review" if is_secure_design else "Threat Modelling",
            "finding_type": "secure_design_review_risk"
            if is_secure_design
            else "threat_model_risk",
            "security_domain": "Product Security",
            "title": risk.threat_scenario or risk.threat_category,
            "description": _description_from_risk(risk),
            "scanner_severity": severity,
            "normalised_severity": severity,
            "confidence": "Medium",
            "exploitability": _exploitability_from_likelihood(risk.likelihood),
            "internet_exposure": _internet_exposure_from_boundary(risk.trust_boundary),
            "asset_criticality": _asset_criticality_from_impact(risk.impact),
            "data_sensitivity": _data_sensitivity_from_asset(risk.asset),
            "privilege_required": "Unknown",
            "existing_mitigations": risk.existing_controls,
            "risk_score": _baseline_score_from_severity(severity),
            "priority": _priority_from_severity(severity),
            "application": risk.application,
            "service": risk.service,
            "component": risk.affected_component,
            "resource": risk.asset,
            "environment": "design",
            "squad": risk.squad,
            "technical_owner": risk.owner,
            "risk_owner": risk.owner,
            "remediation_owner": risk.owner,
            "lifecycle_status": "assigned" if risk.owner else "triaged",
            "remediation_guidance": risk.required_controls,
            "residual_risk": risk.residual_risk,
            "verification_status": "not_started",
            "source_reference": f"{source_tool}://offline/{risk.threat_id}",
        }
    )


def map_threat_model_risks_to_findings(
    risks: list[ThreatModelRisk],
    source_tool: str = "threat-model",
) -> list[ProductSecurityFinding]:
    """Map multiple threat-model risks into ProductSecurityFinding records."""

    return [
        map_threat_model_risk_to_product_security_finding(risk, source_tool=source_tool)
        for risk in risks
    ]


def _description_from_risk(risk: ThreatModelRisk) -> str:
    parts = [f"Scenario: {risk.threat_scenario}"]
    if risk.affected_component:
        parts.append(f"Affected component: {risk.affected_component}")
    if risk.data_flow:
        parts.append(f"Data flow: {risk.data_flow}")
    if risk.trust_boundary:
        parts.append(f"Trust boundary: {risk.trust_boundary}")
    return " | ".join(parts)


def _severity_from_likelihood_and_impact(likelihood: str, impact: str) -> str:
    pair = (likelihood, impact)
    if pair == ("High", "High"):
        return "Critical"
    if "High" in pair:
        return "High"
    if pair == ("Medium", "Medium"):
        return "Medium"
    if "Medium" in pair:
        return "Low"
    return "Info"


def _exploitability_from_likelihood(likelihood: str) -> str:
    if likelihood == "High":
        return "Likely"
    if likelihood == "Medium":
        return "Theoretical"
    return "Unlikely"


def _internet_exposure_from_boundary(trust_boundary: str | None) -> bool:
    if not trust_boundary:
        return False
    return "internet" in trust_boundary.lower() or "public" in trust_boundary.lower()


def _asset_criticality_from_impact(impact: str) -> str:
    if impact == "High":
        return "High"
    if impact == "Medium":
        return "Medium"
    return "Low"


def _data_sensitivity_from_asset(asset: str) -> str:
    value = asset.lower()
    if any(term in value for term in ("customer", "profile", "identity", "patient", "payment")):
        return "Confidential"
    return "Internal"


def _baseline_score_from_severity(severity: str) -> int:
    return {
        "Critical": 90,
        "High": 75,
        "Medium": 50,
        "Low": 25,
        "Info": 5,
    }[severity]


def _priority_from_severity(severity: str) -> str:
    return {
        "Critical": "P0",
        "High": "P1",
        "Medium": "P2",
        "Low": "P3",
        "Info": "P4",
    }[severity]

