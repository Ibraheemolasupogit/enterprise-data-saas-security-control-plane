"""Normalise raw source findings into the common UnifiedFinding schema."""

from typing import Any

from security_control_plane.models.finding import UnifiedFinding


SOURCE_METADATA: dict[str, dict[str, str]] = {
    "saas_posture": {
        "source_repo": "saas-security-posture-monitor",
        "source_system": "SaaS Posture Findings",
        "source_domain": "SaaS Security",
    },
    "snowflake_security": {
        "source_repo": "snowflake-data-platform-security-monitor",
        "source_system": "Snowflake Security Findings",
        "source_domain": "Data Platform Security",
    },
    "iam_governance": {
        "source_repo": "identity-access-governance-automation",
        "source_system": "IAM Governance Findings",
        "source_domain": "Identity Governance",
    },
}


def normalise_finding(raw_finding: dict[str, Any], default_source: str | None = None) -> UnifiedFinding:
    """Convert one raw source finding into a UnifiedFinding."""

    source = str(raw_finding.get("source") or default_source or "").strip()
    metadata = SOURCE_METADATA.get(source, {})
    source_finding_id = raw_finding.get("source_finding_id")

    payload = {
        **raw_finding,
        "finding_id": raw_finding.get("finding_id") or source_finding_id,
        "source": source,
        "source_repo": raw_finding.get("source_repo") or metadata.get("source_repo", "unknown-source-repo"),
        "source_system": raw_finding.get("source_system")
        or raw_finding.get("system")
        or metadata.get("source_system", "Unknown Source System"),
        "source_domain": raw_finding.get("source_domain")
        or raw_finding.get("domain")
        or metadata.get("source_domain", "Unknown Domain"),
        "title": raw_finding.get("title") or "Untitled finding",
        "status": raw_finding.get("status") or "Open",
        "risk_score": raw_finding.get("risk_score", 0),
        "raw_finding": raw_finding,
    }

    return UnifiedFinding.model_validate(payload)


def normalise_findings(
    raw_findings: list[dict[str, Any]], default_source: str | None = None
) -> list[UnifiedFinding]:
    """Convert multiple raw findings into UnifiedFinding objects."""

    return [normalise_finding(raw_finding, default_source=default_source) for raw_finding in raw_findings]


def normalise_routed_findings(
    routed_findings: dict[str, list[dict[str, Any]]],
) -> list[UnifiedFinding]:
    """Normalise findings returned by the offline source router."""

    unified_findings: list[UnifiedFinding] = []
    for source, findings in routed_findings.items():
        unified_findings.extend(normalise_findings(findings, default_source=source))
    return unified_findings
