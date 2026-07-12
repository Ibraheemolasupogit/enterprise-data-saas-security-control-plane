"""Tests for Product Security dashboard helpers."""

import json
from pathlib import Path

import pandas as pd

from dashboard.product_security_helpers import (
    PRODUCT_SECURITY_OUTPUT_FILES,
    calculate_product_security_kpis,
    load_product_security_dashboard_data,
    missing_product_security_output_files,
    sort_top_product_security_risks,
)


def test_missing_product_security_output_files_reports_required_files(tmp_path: Path) -> None:
    missing = missing_product_security_output_files(tmp_path)

    assert sorted(path.name for path in missing) == sorted(PRODUCT_SECURITY_OUTPUT_FILES.values())


def test_load_product_security_dashboard_data_reads_files(tmp_path: Path) -> None:
    _write_required_product_security_files(tmp_path)

    data = load_product_security_dashboard_data(tmp_path)

    assert set(data) == set(PRODUCT_SECURITY_OUTPUT_FILES)
    assert data["findings"].iloc[0]["finding_id"] == "F-1"
    assert data["manifest"]["pipeline_name"] == "product-security-offline-pipeline"


def test_calculate_product_security_kpis() -> None:
    findings = pd.DataFrame(
        [
            {
                "finding_id": "F-1",
                "normalised_severity": "Critical",
                "internet_exposure": True,
                "sla_status": "Overdue",
                "verification_status": "not_started",
                "remediation_owner": "identity-platform",
                "risk_score": 100,
                "squad": "identity-platform",
            },
            {
                "finding_id": "F-2",
                "normalised_severity": "Low",
                "internet_exposure": False,
                "sla_status": "Within SLA",
                "verification_status": "passed",
                "remediation_owner": "",
                "risk_score": 20,
                "squad": "data-access",
            },
        ]
    )
    scorecard = pd.DataFrame(
        [
            {"squad": "identity-platform", "security_champion": "champion@example.invalid"},
            {"squad": "data-access", "security_champion": ""},
        ]
    )

    assert calculate_product_security_kpis(findings, scorecard) == {
        "total_findings": 2,
        "critical_high_findings": 1,
        "internet_facing_critical_high_findings": 1,
        "overdue_findings": 1,
        "findings_awaiting_verification": 1,
        "findings_without_named_owners": 1,
        "average_risk_score": 60.0,
        "squads_represented": 2,
        "security_champion_coverage_percentage": 50.0,
    }


def test_sort_top_product_security_risks() -> None:
    findings = pd.DataFrame(
        [
            {
                "finding_id": "F-LOW",
                "priority": "P3",
                "risk_score": 20,
                "application": "b",
                "service": "svc",
            },
            {
                "finding_id": "F-HIGH",
                "priority": "P0",
                "risk_score": 95,
                "application": "a",
                "service": "svc",
            },
        ]
    )

    assert list(sort_top_product_security_risks(findings)["finding_id"]) == ["F-HIGH", "F-LOW"]


def _write_required_product_security_files(base_path: Path) -> None:
    (base_path / PRODUCT_SECURITY_OUTPUT_FILES["findings"]).write_text(
        "finding_id,normalised_severity,internet_exposure,sla_status,"
        "verification_status,remediation_owner,risk_score,squad,priority,"
        "application,service\n"
        "F-1,High,true,Overdue,not_started,identity-platform,90,"
        "identity-platform,P0,app,svc\n",
        encoding="utf-8",
    )
    (base_path / PRODUCT_SECURITY_OUTPUT_FILES["remediation"]).write_text(
        "finding_id,sla_status\nF-1,Overdue\n",
        encoding="utf-8",
    )
    (base_path / PRODUCT_SECURITY_OUTPUT_FILES["scorecard"]).write_text(
        "squad,security_champion\nidentity-platform,champion@example.invalid\n",
        encoding="utf-8",
    )
    (base_path / PRODUCT_SECURITY_OUTPUT_FILES["control_coverage"]).write_text(
        json.dumps([{"internal_policy": "PSDLC-001"}]),
        encoding="utf-8",
    )
    (base_path / PRODUCT_SECURITY_OUTPUT_FILES["threat_model"]).write_text(
        json.dumps([{"threat_id": "TM-1"}]),
        encoding="utf-8",
    )
    (base_path / PRODUCT_SECURITY_OUTPUT_FILES["manifest"]).write_text(
        json.dumps({"pipeline_name": "product-security-offline-pipeline"}),
        encoding="utf-8",
    )
