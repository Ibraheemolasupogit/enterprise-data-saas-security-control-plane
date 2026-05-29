"""Tests for JSON and CSV export generation."""

import csv
import json

from security_control_plane.models.finding import UnifiedFinding
from security_control_plane.reporting.csv_exporter import (
    export_control_mapping_summary_csv,
    export_remediation_tracker_csv,
    export_risk_score_summary_csv,
    export_unified_findings_csv,
)
from security_control_plane.reporting.json_exporter import export_unified_findings_json


def _finding() -> UnifiedFinding:
    return UnifiedFinding.model_validate(
        {
            "finding_id": "EXPORT-001",
            "source": "test_source",
            "source_repo": "test-repo",
            "source_system": "Test System",
            "source_domain": "SaaS Security",
            "title": "Export finding",
            "severity": "High",
            "status": "Open",
            "risk_score": 80,
            "category": "administrative_access",
            "remediation_owner": "security-owner",
            "sla_status": "Within SLA",
            "evidence_completeness_score": 100,
        }
    )


def test_json_export_writes_unified_findings(tmp_path) -> None:
    output_path = export_unified_findings_json([_finding()], tmp_path)

    payload = json.loads(output_path.read_text(encoding="utf-8"))

    assert output_path.name == "unified_findings.json"
    assert payload[0]["finding_id"] == "EXPORT-001"


def test_csv_exports_write_expected_files(tmp_path) -> None:
    finding = _finding()

    unified_path = export_unified_findings_csv([finding], tmp_path)
    risk_path = export_risk_score_summary_csv(
        [
            {
                "dimension": "severity",
                "value": "High",
                "severity": "High",
                "finding_count": 1,
                "average_risk_score": 80.0,
                "risk_rating": "High",
            }
        ],
        tmp_path,
    )
    control_path = export_control_mapping_summary_csv(
        [
            {
                "cis_control": "CIS-1.1",
                "nist_category": "PR.AC",
                "iso_domain": "Access Control",
                "severity": "High",
                "finding_count": 1,
                "average_risk_score": 80.0,
            }
        ],
        tmp_path,
    )
    remediation_path = export_remediation_tracker_csv(
        [
            {
                "finding_id": "EXPORT-001",
                "title": "Export finding",
                "severity": "High",
                "risk_score": 80,
                "source_domain": "SaaS Security",
                "source_repo": "test-repo",
                "category": "administrative_access",
                "remediation_owner": "security-owner",
                "status": "Open",
                "due_date": None,
                "sla_status": "Within SLA",
                "recommendation": "Fix it.",
            }
        ],
        tmp_path,
    )

    assert unified_path.name == "unified_findings.csv"
    assert risk_path.name == "risk_score_summary.csv"
    assert control_path.name == "control_mapping_summary.csv"
    assert remediation_path.name == "remediation_tracker.csv"

    with unified_path.open(encoding="utf-8", newline="") as file:
        rows = list(csv.DictReader(file))

    assert rows[0]["finding_id"] == "EXPORT-001"
    assert rows[0]["evidence_completeness_score"] == "100"
