"""Build remediation tracker records from unified findings."""

from typing import Any

from security_control_plane.models.finding import UnifiedFinding
from security_control_plane.remediation.sla_calculator import calculate_sla_status


def build_remediation_tracker(
    findings: list[UnifiedFinding], today: Any | None = None
) -> list[dict[str, Any]]:
    """Build remediation tracker rows for unified findings."""

    return [_tracker_row(finding, today=today) for finding in findings]


def _tracker_row(finding: UnifiedFinding, today: Any | None = None) -> dict[str, Any]:
    remediation_owner = getattr(finding, "remediation_owner", None) or finding.owner or "Unassigned"

    return {
        "finding_id": finding.finding_id,
        "title": finding.title,
        "severity": finding.severity,
        "risk_score": finding.risk_score,
        "source_domain": finding.source_domain,
        "source_repo": finding.source_repo,
        "category": finding.category,
        "remediation_owner": remediation_owner,
        "status": finding.status,
        "due_date": getattr(finding, "due_date", None),
        "sla_status": calculate_sla_status(finding, today=today),
        "recommendation": getattr(finding, "recommendation", None),
    }
