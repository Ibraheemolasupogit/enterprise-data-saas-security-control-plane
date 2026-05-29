"""Markdown report generation for offline pipeline outputs."""

from pathlib import Path
from typing import Any

from jinja2 import Environment, FileSystemLoader, select_autoescape

from security_control_plane.models.finding import UnifiedFinding


REPORT_TEMPLATE_DIR = Path(__file__).parent / "templates"

DEFAULT_REPORT_PATHS = {
    "executive_summary": Path("reports/executive_summary.md"),
    "technical_report": Path("reports/technical_report.md"),
    "remediation_plan": Path("reports/remediation_plan.md"),
    "compliance_evidence_pack": Path("reports/compliance_evidence_pack.md"),
}


def generate_markdown_reports(
    findings: list[UnifiedFinding],
    risk_summary: dict[str, Any],
    risk_score_summary: list[dict[str, Any]],
    control_mapping_summary: list[dict[str, Any]],
    remediation_tracker: list[dict[str, Any]],
    report_paths: dict[str, str | Path] | None = None,
    project_name: str = "enterprise-data-saas-security-control-plane",
    scan_summary: dict[str, Any] | None = None,
) -> dict[str, Path]:
    """Generate all markdown reports and return their paths."""

    resolved_paths = _resolve_report_paths(report_paths)
    context = build_report_context(
        findings=findings,
        risk_summary=risk_summary,
        risk_score_summary=risk_score_summary,
        control_mapping_summary=control_mapping_summary,
        remediation_tracker=remediation_tracker,
        project_name=project_name,
        scan_summary=scan_summary or {},
    )

    template_map = {
        "executive_summary": "executive_summary.md.j2",
        "technical_report": "technical_report.md.j2",
        "remediation_plan": "remediation_plan.md.j2",
        "compliance_evidence_pack": "compliance_evidence_pack.md.j2",
    }

    environment = _template_environment()
    generated_paths: dict[str, Path] = {}
    for report_name, template_name in template_map.items():
        output_path = resolved_paths[report_name]
        output_path.parent.mkdir(parents=True, exist_ok=True)
        rendered = environment.get_template(template_name).render(**context)
        output_path.write_text(rendered.rstrip() + "\n", encoding="utf-8")
        generated_paths[report_name] = output_path
    return generated_paths


def build_report_context(
    findings: list[UnifiedFinding],
    risk_summary: dict[str, Any],
    risk_score_summary: list[dict[str, Any]],
    control_mapping_summary: list[dict[str, Any]],
    remediation_tracker: list[dict[str, Any]],
    project_name: str,
    scan_summary: dict[str, Any],
) -> dict[str, Any]:
    """Build the shared template context for markdown reports."""

    finding_rows = [_finding_row(finding) for finding in findings]
    high_risk_findings = [
        row for row in finding_rows if row["severity"] in {"Critical", "High"} or row["risk_score"] >= 70
    ]
    weak_evidence_findings = [
        row for row in finding_rows if row.get("evidence_completeness_score", 0) < 60
    ]
    unmapped_findings = [
        row
        for row in finding_rows
        if not any(row.get(field) for field in ("cis_control", "nist_category", "iso_domain"))
    ]

    return {
        "project_name": project_name,
        "scan_summary": scan_summary,
        "risk_summary": _risk_summary_defaults(risk_summary),
        "risk_score_summary": risk_score_summary,
        "control_mapping_summary": control_mapping_summary,
        "remediation_tracker": remediation_tracker,
        "findings": finding_rows,
        "top_10_risks": sorted(finding_rows, key=lambda row: row["risk_score"], reverse=True)[:10],
        "risk_by_source_domain": _risk_dimension_rows(risk_score_summary, "source_domain"),
        "findings_by_source_domain": _group_count_rows(finding_rows, "source_domain"),
        "findings_by_severity": _group_count_rows(finding_rows, "severity"),
        "findings_by_category": _group_count_rows(finding_rows, "category"),
        "high_risk_findings": high_risk_findings,
        "findings_by_owner": _group_count_rows(remediation_tracker, "remediation_owner"),
        "findings_by_sla_status": _group_count_rows(remediation_tracker, "sla_status"),
        "overdue_findings": [
            row for row in remediation_tracker if row.get("sla_status") == "Overdue"
        ],
        "due_soon_findings": [
            row for row in remediation_tracker if row.get("sla_status") == "Due Soon"
        ],
        "priority_remediation": sorted(
            remediation_tracker,
            key=lambda row: row.get("risk_score") or 0,
            reverse=True,
        )[:10],
        "cis_summary": _group_mapping_rows(control_mapping_summary, "cis_control"),
        "nist_summary": _group_mapping_rows(control_mapping_summary, "nist_category"),
        "iso_summary": _group_mapping_rows(control_mapping_summary, "iso_domain"),
        "unmapped_findings": unmapped_findings,
        "average_evidence_completeness": _average_evidence_score(finding_rows),
        "weak_evidence_findings": weak_evidence_findings,
        "executive_interpretation": _executive_interpretation(risk_summary, remediation_tracker),
    }


def _template_environment() -> Environment:
    return Environment(
        loader=FileSystemLoader(REPORT_TEMPLATE_DIR),
        autoescape=select_autoescape(default=False),
        trim_blocks=True,
        lstrip_blocks=True,
    )


def _resolve_report_paths(report_paths: dict[str, str | Path] | None) -> dict[str, Path]:
    paths = dict(DEFAULT_REPORT_PATHS)
    for name, path in (report_paths or {}).items():
        if path:
            paths[name] = Path(path)
    return paths


def _finding_row(finding: UnifiedFinding) -> dict[str, Any]:
    payload = finding.model_dump(mode="json")
    return {
        "finding_id": payload.get("finding_id", ""),
        "title": payload.get("title", ""),
        "severity": payload.get("severity", ""),
        "risk_score": payload.get("risk_score", 0),
        "source_domain": payload.get("source_domain", ""),
        "source_repo": payload.get("source_repo", ""),
        "source_system": payload.get("source_system", ""),
        "category": payload.get("category", ""),
        "status": payload.get("status", ""),
        "resource_id": payload.get("resource_id", ""),
        "cis_control": payload.get("cis_control", ""),
        "nist_category": payload.get("nist_category", ""),
        "iso_domain": payload.get("iso_domain", ""),
        "evidence_completeness_score": payload.get("evidence_completeness_score", 0) or 0,
        "recommendation": payload.get("recommendation", ""),
        "remediation_owner": payload.get("remediation_owner") or payload.get("owner", ""),
        "due_date": payload.get("due_date", ""),
        "sla_status": payload.get("sla_status", ""),
    }


def _risk_summary_defaults(risk_summary: dict[str, Any]) -> dict[str, Any]:
    defaults = {
        "total_findings": 0,
        "open_findings": 0,
        "critical_findings": 0,
        "high_findings": 0,
        "average_risk_score": 0,
        "risk_rating": "Info",
    }
    return {**defaults, **risk_summary}


def _risk_dimension_rows(rows: list[dict[str, Any]], dimension: str) -> list[dict[str, Any]]:
    return [row for row in rows if row.get("dimension") == dimension]


def _group_count_rows(rows: list[dict[str, Any]], field_name: str) -> list[dict[str, Any]]:
    grouped: dict[str, int] = {}
    for row in rows:
        value = str(row.get(field_name) or "Unassigned")
        grouped[value] = grouped.get(value, 0) + 1
    return [
        {"value": value, "finding_count": count}
        for value, count in sorted(grouped.items(), key=lambda item: (-item[1], item[0]))
    ]


def _group_mapping_rows(rows: list[dict[str, Any]], field_name: str) -> list[dict[str, Any]]:
    grouped: dict[str, list[dict[str, Any]]] = {}
    for row in rows:
        value = str(row.get(field_name) or "Unmapped")
        grouped.setdefault(value, []).append(row)
    return [
        {
            field_name: value,
            "finding_count": sum(item.get("finding_count", 0) for item in group_rows),
            "average_risk_score": calculate_average_risk_score_from_rows(group_rows),
        }
        for value, group_rows in sorted(grouped.items())
    ]


def calculate_average_risk_score_from_rows(rows: list[dict[str, Any]]) -> float:
    """Calculate a weighted average risk score from summary rows."""

    total_count = sum(row.get("finding_count", 0) for row in rows)
    if total_count == 0:
        return 0.0
    weighted_total = sum(
        float(row.get("average_risk_score", 0)) * int(row.get("finding_count", 0))
        for row in rows
    )
    return round(weighted_total / total_count, 2)


def _average_evidence_score(finding_rows: list[dict[str, Any]]) -> float:
    if not finding_rows:
        return 0.0
    scores = [float(row.get("evidence_completeness_score") or 0) for row in finding_rows]
    return round(sum(scores) / len(scores), 2)


def _executive_interpretation(
    risk_summary: dict[str, Any],
    remediation_tracker: list[dict[str, Any]],
) -> str:
    overdue_count = sum(1 for row in remediation_tracker if row.get("sla_status") == "Overdue")
    average_score = risk_summary.get("average_risk_score", 0)
    rating = risk_summary.get("risk_rating", "Info")
    return (
        f"The offline sample data currently shows an overall {rating} risk posture "
        f"with an average risk score of {average_score}. "
        f"There are {overdue_count} overdue remediation items in the generated tracker."
    )
