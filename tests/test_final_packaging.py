"""Tests for final Product Security packaging assumptions."""

from pathlib import Path


def test_makefile_exposes_final_product_security_targets() -> None:
    makefile = Path("Makefile").read_text(encoding="utf-8")

    for target in (
        "quality:",
        "test:",
        "lint:",
        "run:",
        "dashboard-check:",
        "product-security:",
        "product-security-ci:",
        "verify-product-security-evidence:",
    ):
        assert target in makefile


def test_curated_product_security_sample_artifacts_exist() -> None:
    expected_outputs = {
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
    expected_reports = {
        "product_security_summary.md",
        "product_security_risk_register.md",
    }

    output_sample_dir = Path("outputs/sample/product_security")
    report_sample_dir = Path("reports/sample/product_security")

    assert {path.name for path in output_sample_dir.iterdir()} == expected_outputs
    assert {path.name for path in report_sample_dir.iterdir()} == expected_reports
