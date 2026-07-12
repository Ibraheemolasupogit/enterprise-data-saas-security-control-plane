"""Tests for deterministic Product Security output generation."""

import csv
import json
from datetime import date
from pathlib import Path

from security_control_plane.product_security.pipeline import run_product_security_pipeline
from security_control_plane.product_security.reporting.exports import (
    PRODUCT_SECURITY_FINDING_FIELDS,
    PRODUCT_SECURITY_REMEDIATION_FIELDS,
    SQUAD_SCORECARD_FIELDS,
)


EXPECTED_OUTPUT_FILES = {
    "normalised-product-security-findings.json",
    "normalised-product-security-findings.csv",
    "product-security-risk-register.json",
    "product-security-remediation-register.csv",
    "security-exceptions.json",
    "threat-model-risk-register.json",
    "squad-security-scorecard.csv",
    "overdue-findings.csv",
    "product-security-control-coverage.json",
    "product-security-evidence-manifest.json",
}


def test_product_security_pipeline_generates_expected_output_files(tmp_path: Path) -> None:
    output_dir = tmp_path / "outputs"
    report_dir = tmp_path / "reports"

    result = run_product_security_pipeline(
        output_dir=output_dir,
        report_dir=report_dir,
        base_date=date(2026, 7, 11),
    )

    assert {path.name for path in output_dir.iterdir()} == EXPECTED_OUTPUT_FILES
    assert result["summary"]["total_findings"] == 9
    assert (report_dir / "product_security_summary.md").exists()
    assert (report_dir / "product_security_risk_register.md").exists()


def test_json_outputs_are_deterministic_across_repeated_runs(tmp_path: Path) -> None:
    first_output = tmp_path / "first_outputs"
    second_output = tmp_path / "second_outputs"

    run_product_security_pipeline(
        output_dir=first_output,
        report_dir=tmp_path / "first_reports",
        base_date=date(2026, 7, 11),
    )
    run_product_security_pipeline(
        output_dir=second_output,
        report_dir=tmp_path / "second_reports",
        base_date=date(2026, 7, 11),
    )

    assert (
        first_output / "normalised-product-security-findings.json"
    ).read_text() == (
        second_output / "normalised-product-security-findings.json"
    ).read_text()
    assert (first_output / "product-security-risk-register.json").read_text() == (
        second_output / "product-security-risk-register.json"
    ).read_text()


def test_csv_outputs_have_stable_columns(tmp_path: Path) -> None:
    output_dir = tmp_path / "outputs"
    run_product_security_pipeline(
        output_dir=output_dir,
        report_dir=tmp_path / "reports",
        base_date=date(2026, 7, 11),
    )

    assert _csv_header(output_dir / "normalised-product-security-findings.csv") == (
        PRODUCT_SECURITY_FINDING_FIELDS
    )
    assert _csv_header(output_dir / "product-security-remediation-register.csv") == (
        PRODUCT_SECURITY_REMEDIATION_FIELDS
    )
    assert _csv_header(output_dir / "squad-security-scorecard.csv") == SQUAD_SCORECARD_FIELDS


def test_output_records_include_source_traceability(tmp_path: Path) -> None:
    output_dir = tmp_path / "outputs"
    run_product_security_pipeline(
        output_dir=output_dir,
        report_dir=tmp_path / "reports",
        base_date=date(2026, 7, 11),
    )

    findings = json.loads(
        (output_dir / "normalised-product-security-findings.json").read_text(encoding="utf-8")
    )

    assert findings
    assert all(row["source_tool"] for row in findings)
    assert all(row["source_reference"] for row in findings)
    assert all(row["finding_id"] for row in findings)
    assert all(row["fingerprint"] for row in findings)


def test_threat_model_scorecard_and_control_coverage_outputs_are_generated(
    tmp_path: Path,
) -> None:
    output_dir = tmp_path / "outputs"
    run_product_security_pipeline(
        output_dir=output_dir,
        report_dir=tmp_path / "reports",
        base_date=date(2026, 7, 11),
    )

    threat_register = json.loads(
        (output_dir / "threat-model-risk-register.json").read_text(encoding="utf-8")
    )
    coverage = json.loads(
        (output_dir / "product-security-control-coverage.json").read_text(encoding="utf-8")
    )

    assert {row["mapped_finding_id"] for row in threat_register} == {"TM-001", "APPSEC-SDR-001"}
    assert any(row["internal_policy"] == "PSDLC-004" for row in coverage)
    assert _csv_row_count(output_dir / "squad-security-scorecard.csv") == 3


def test_empty_exception_output_is_handled_gracefully(tmp_path: Path) -> None:
    output_dir = tmp_path / "outputs"
    run_product_security_pipeline(
        output_dir=output_dir,
        report_dir=tmp_path / "reports",
        base_date=date(2026, 7, 11),
    )

    assert json.loads((output_dir / "security-exceptions.json").read_text(encoding="utf-8")) == []


def test_existing_core_pipeline_output_names_are_not_used_by_product_security_pipeline(
    tmp_path: Path,
) -> None:
    output_dir = tmp_path / "outputs"
    run_product_security_pipeline(
        output_dir=output_dir,
        report_dir=tmp_path / "reports",
        base_date=date(2026, 7, 11),
    )

    generated_names = {path.name for path in output_dir.iterdir()}

    assert "unified_findings.json" not in generated_names
    assert "unified_findings.csv" not in generated_names
    assert "risk_score_summary.csv" not in generated_names
    assert "control_mapping_summary.csv" not in generated_names
    assert "remediation_tracker.csv" not in generated_names


def _csv_header(path: Path) -> list[str]:
    with path.open("r", encoding="utf-8", newline="") as file:
        return list(csv.DictReader(file).fieldnames or [])


def _csv_row_count(path: Path) -> int:
    with path.open("r", encoding="utf-8", newline="") as file:
        return sum(1 for _ in csv.DictReader(file))
