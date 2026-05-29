"""Risk summary calculations for unified offline findings."""

from collections import defaultdict
from typing import Any, Iterable

from security_control_plane.models.finding import UnifiedFinding


SEVERITIES = ("Critical", "High", "Medium", "Low", "Info")


def risk_rating_for_score(score: float) -> str:
    """Return the risk rating band for an average risk score."""

    if score >= 90:
        return "Critical"
    if score >= 70:
        return "High"
    if score >= 40:
        return "Medium"
    if score >= 10:
        return "Low"
    return "Info"


def calculate_average_risk_score(findings: Iterable[UnifiedFinding]) -> float:
    """Calculate the average risk score for a finding collection."""

    finding_list = list(findings)
    if not finding_list:
        return 0.0
    return round(sum(finding.risk_score for finding in finding_list) / len(finding_list), 2)


def count_by_severity(findings: Iterable[UnifiedFinding]) -> dict[str, int]:
    """Count findings in each supported severity band."""

    counts = dict.fromkeys(SEVERITIES, 0)
    for finding in findings:
        counts[finding.severity] += 1
    return counts


def build_risk_summary(findings: Iterable[UnifiedFinding]) -> dict[str, Any]:
    """Build a high-level risk summary for unified findings."""

    finding_list = list(findings)
    severity_counts = count_by_severity(finding_list)
    average_score = calculate_average_risk_score(finding_list)

    return {
        "total_findings": len(finding_list),
        "open_findings": sum(1 for finding in finding_list if finding.status == "Open"),
        "critical_findings": severity_counts["Critical"],
        "high_findings": severity_counts["High"],
        "medium_findings": severity_counts["Medium"],
        "low_findings": severity_counts["Low"],
        "info_findings": severity_counts["Info"],
        "average_risk_score": average_score,
        "risk_rating": risk_rating_for_score(average_score),
        "risk_by_source_domain": group_risk_by_field(finding_list, "source_domain"),
        "risk_by_source_repo": group_risk_by_field(finding_list, "source_repo"),
        "risk_by_category": group_risk_by_field(finding_list, "category"),
        "risk_by_remediation_owner": group_risk_by_field(finding_list, "remediation_owner"),
        "risk_by_compliance_control": group_risk_by_field(finding_list, "control_id"),
    }


def build_risk_score_summary_rows(findings: Iterable[UnifiedFinding]) -> list[dict[str, Any]]:
    """Build export-friendly risk summary rows across common grouping dimensions."""

    finding_list = list(findings)
    rows: list[dict[str, Any]] = []
    for dimension, field_name in (
        ("source_domain", "source_domain"),
        ("source_repo", "source_repo"),
        ("severity", "severity"),
        ("category", "category"),
    ):
        grouped = group_risk_by_field(finding_list, field_name)
        rows.extend(
            {
                "dimension": dimension,
                "value": value,
                "source_domain": value if dimension == "source_domain" else None,
                "source_repo": value if dimension == "source_repo" else None,
                "severity": value if dimension == "severity" else None,
                "category": value if dimension == "category" else None,
                "finding_count": metrics["total_findings"],
                "average_risk_score": metrics["average_risk_score"],
                "risk_rating": metrics["risk_rating"],
            }
            for value, metrics in grouped.items()
        )
    return rows


def group_risk_by_field(findings: Iterable[UnifiedFinding], field_name: str) -> dict[str, dict[str, Any]]:
    """Group finding counts and risk by a UnifiedFinding field or extra attribute."""

    grouped: dict[str, list[UnifiedFinding]] = defaultdict(list)
    for finding in findings:
        value = _finding_value(finding, field_name)
        grouped[_normalise_group_value(value)].append(finding)

    return {
        group: {
            "total_findings": len(group_findings),
            "open_findings": sum(1 for finding in group_findings if finding.status == "Open"),
            "average_risk_score": calculate_average_risk_score(group_findings),
            "risk_rating": risk_rating_for_score(calculate_average_risk_score(group_findings)),
        }
        for group, group_findings in sorted(grouped.items())
    }


def _finding_value(finding: UnifiedFinding, field_name: str) -> Any:
    if field_name == "remediation_owner":
        return getattr(finding, "remediation_owner", None) or finding.owner
    return getattr(finding, field_name, None)


def _normalise_group_value(value: Any) -> str:
    if value is None or value == "":
        return "Unassigned"
    return str(value)
