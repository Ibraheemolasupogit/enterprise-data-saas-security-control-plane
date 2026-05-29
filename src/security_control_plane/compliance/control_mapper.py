"""Compliance control mapping summaries for unified findings."""

from collections import defaultdict
from typing import Any, Iterable

from security_control_plane.models.finding import UnifiedFinding
from security_control_plane.scoring.risk_scorer import calculate_average_risk_score


CONTROL_FIELDS = ("cis_control", "nist_category", "iso_domain")


def build_control_mapping_summary(findings: Iterable[UnifiedFinding]) -> list[dict[str, Any]]:
    """Build a summary grouped by control mappings and severity."""

    grouped: dict[tuple[str, str, str, str], list[UnifiedFinding]] = defaultdict(list)
    for finding in findings:
        key = (
            _normalise_control_value(getattr(finding, "cis_control", None)),
            _normalise_control_value(getattr(finding, "nist_category", None)),
            _normalise_control_value(getattr(finding, "iso_domain", None)),
            finding.severity,
        )
        grouped[key].append(finding)

    rows = []
    for (cis_control, nist_category, iso_domain, severity), group_findings in sorted(grouped.items()):
        rows.append(
            {
                "cis_control": cis_control,
                "nist_category": nist_category,
                "iso_domain": iso_domain,
                "severity": severity,
                "finding_count": len(group_findings),
                "average_risk_score": calculate_average_risk_score(group_findings),
            }
        )
    return rows


def identify_unmapped_findings(findings: Iterable[UnifiedFinding]) -> list[UnifiedFinding]:
    """Return findings with no CIS, NIST, or ISO mapping."""

    return [
        finding
        for finding in findings
        if not any(_has_mapping(getattr(finding, field_name, None)) for field_name in CONTROL_FIELDS)
    ]


def _normalise_control_value(value: Any) -> str:
    if not _has_mapping(value):
        return "Unmapped"
    return str(value)


def _has_mapping(value: Any) -> bool:
    return value is not None and str(value).strip() not in {"", "Unmapped", "None"}
