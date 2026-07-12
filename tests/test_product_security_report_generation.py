"""Tests for Product Security markdown report generation."""

from datetime import date
from pathlib import Path

from security_control_plane.product_security.pipeline import run_product_security_pipeline


def test_product_security_reports_are_generated(tmp_path: Path) -> None:
    report_dir = tmp_path / "reports"

    run_product_security_pipeline(
        output_dir=tmp_path / "outputs",
        report_dir=report_dir,
        base_date=date(2026, 7, 11),
    )

    assert (report_dir / "product_security_summary.md").exists()
    assert (report_dir / "product_security_risk_register.md").exists()


def test_summary_report_includes_required_sections(tmp_path: Path) -> None:
    report_dir = tmp_path / "reports"

    run_product_security_pipeline(
        output_dir=tmp_path / "outputs",
        report_dir=report_dir,
        base_date=date(2026, 7, 11),
    )

    report = (report_dir / "product_security_summary.md").read_text(encoding="utf-8")

    assert "## Highest-Risk Application Findings" in report
    assert "## Findings By Application" in report
    assert "## Findings By Squad" in report
    assert "## Findings By Source Tool" in report
    assert "## Threat-Model Risks Without Implemented Controls" in report
    assert "synthetic offline Product Security data only" in report


def test_risk_register_report_includes_control_coverage(tmp_path: Path) -> None:
    report_dir = tmp_path / "reports"

    run_product_security_pipeline(
        output_dir=tmp_path / "outputs",
        report_dir=report_dir,
        base_date=date(2026, 7, 11),
    )

    report = (report_dir / "product_security_risk_register.md").read_text(encoding="utf-8")

    assert "# Product Security Risk Register" in report
    assert "## Control Coverage" in report
    assert "PSDLC-004" in report
