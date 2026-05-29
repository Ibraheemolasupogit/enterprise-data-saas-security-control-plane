"""CSV export helpers for pipeline outputs."""

import csv
from pathlib import Path
from typing import Any

from security_control_plane.models.finding import UnifiedFinding


UNIFIED_FINDING_FIELDS = [
    "finding_id",
    "source_system",
    "source_repo",
    "source_domain",
    "title",
    "description",
    "resource_type",
    "resource_name",
    "resource_id",
    "category",
    "severity",
    "risk_score",
    "cis_control",
    "nist_category",
    "iso_domain",
    "recommendation",
    "remediation_owner",
    "status",
    "due_date",
    "sla_status",
    "evidence_completeness_score",
    "scan_id",
    "environment",
]

RISK_SUMMARY_FIELDS = [
    "dimension",
    "value",
    "source_domain",
    "source_repo",
    "severity",
    "category",
    "finding_count",
    "average_risk_score",
    "risk_rating",
]

CONTROL_MAPPING_FIELDS = [
    "cis_control",
    "nist_category",
    "iso_domain",
    "severity",
    "finding_count",
    "average_risk_score",
]

REMEDIATION_TRACKER_FIELDS = [
    "finding_id",
    "title",
    "severity",
    "risk_score",
    "source_domain",
    "source_repo",
    "category",
    "remediation_owner",
    "status",
    "due_date",
    "sla_status",
    "recommendation",
]


def export_unified_findings_csv(findings: list[UnifiedFinding], output_dir: str | Path) -> Path:
    """Export unified findings to outputs/unified_findings.csv."""

    rows = [_finding_to_row(finding) for finding in findings]
    return _write_csv(Path(output_dir) / "unified_findings.csv", UNIFIED_FINDING_FIELDS, rows)


def export_risk_score_summary_csv(rows: list[dict[str, Any]], output_dir: str | Path) -> Path:
    """Export risk score summary rows."""

    return _write_csv(Path(output_dir) / "risk_score_summary.csv", RISK_SUMMARY_FIELDS, rows)


def export_control_mapping_summary_csv(rows: list[dict[str, Any]], output_dir: str | Path) -> Path:
    """Export control mapping summary rows."""

    return _write_csv(Path(output_dir) / "control_mapping_summary.csv", CONTROL_MAPPING_FIELDS, rows)


def export_remediation_tracker_csv(rows: list[dict[str, Any]], output_dir: str | Path) -> Path:
    """Export remediation tracker rows."""

    return _write_csv(Path(output_dir) / "remediation_tracker.csv", REMEDIATION_TRACKER_FIELDS, rows)


def _finding_to_row(finding: UnifiedFinding) -> dict[str, Any]:
    return {field_name: getattr(finding, field_name, None) for field_name in UNIFIED_FINDING_FIELDS}


def _write_csv(path: Path, fieldnames: list[str], rows: list[dict[str, Any]]) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("w", encoding="utf-8", newline="") as file:
        writer = csv.DictWriter(file, fieldnames=fieldnames, extrasaction="ignore")
        writer.writeheader()
        writer.writerows(rows)
    return path
