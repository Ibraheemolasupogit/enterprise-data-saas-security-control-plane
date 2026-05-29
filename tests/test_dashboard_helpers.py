"""Tests for dashboard data helpers."""

import pandas as pd

from dashboard.dashboard_helpers import (
    REQUIRED_OUTPUT_FILES,
    calculate_kpis,
    load_dashboard_data,
    missing_output_files,
)


def test_missing_output_files_reports_required_files(tmp_path) -> None:
    missing = missing_output_files(tmp_path)

    assert sorted(path.name for path in missing) == sorted(REQUIRED_OUTPUT_FILES.values())


def test_load_dashboard_data_reads_generated_files(tmp_path) -> None:
    for filename in REQUIRED_OUTPUT_FILES.values():
        (tmp_path / filename).write_text("finding_id,status,severity,risk_score\nF-1,Open,High,80\n")

    data = load_dashboard_data(tmp_path)

    assert set(data) == set(REQUIRED_OUTPUT_FILES)
    assert data["unified_findings"].iloc[0]["finding_id"] == "F-1"


def test_calculate_kpis() -> None:
    findings = pd.DataFrame(
        [
            {
                "finding_id": "F-1",
                "status": "Open",
                "severity": "High",
                "risk_score": 80,
                "evidence_completeness_score": 50,
                "sla_status": "Overdue",
            },
            {
                "finding_id": "F-2",
                "status": "Remediated",
                "severity": "Critical",
                "risk_score": 100,
                "evidence_completeness_score": 100,
                "sla_status": "Closed",
            },
        ]
    )
    remediation = pd.DataFrame([{"finding_id": "F-1", "sla_status": "Overdue"}])

    kpis = calculate_kpis(findings, remediation)

    assert kpis == {
        "total_findings": 2,
        "open_findings": 1,
        "critical_findings": 1,
        "high_findings": 1,
        "average_risk_score": 90.0,
        "evidence_completeness_average": 75.0,
        "overdue_findings": 1,
    }
