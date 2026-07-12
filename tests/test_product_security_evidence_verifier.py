"""Tests for Product Security evidence verification script."""

from datetime import date
from importlib.util import module_from_spec, spec_from_file_location
from pathlib import Path
from types import ModuleType

from security_control_plane.product_security.pipeline import run_product_security_pipeline


def test_verify_product_security_evidence_passes_for_generated_artifacts(tmp_path: Path) -> None:
    verifier = _load_verifier()
    output_dir = tmp_path / "outputs"

    run_product_security_pipeline(
        output_dir=output_dir,
        report_dir=tmp_path / "reports",
        base_date=date(2026, 7, 11),
    )

    assert verifier.verify_product_security_evidence(output_dir=output_dir) == []


def test_verify_product_security_evidence_reports_checksum_mismatch(tmp_path: Path) -> None:
    verifier = _load_verifier()
    output_dir = tmp_path / "outputs"

    run_product_security_pipeline(
        output_dir=output_dir,
        report_dir=tmp_path / "reports",
        base_date=date(2026, 7, 11),
    )
    (output_dir / "normalised-product-security-findings.json").write_text(
        "[]\n",
        encoding="utf-8",
    )

    errors = verifier.verify_product_security_evidence(output_dir=output_dir)

    assert any("Checksum mismatch" in error for error in errors)


def test_verify_product_security_evidence_reports_missing_artifact(tmp_path: Path) -> None:
    verifier = _load_verifier()

    errors = verifier.verify_product_security_evidence(output_dir=tmp_path / "missing")

    assert any("Missing expected Product Security artifact" in error for error in errors)


def _load_verifier() -> ModuleType:
    script_path = Path("scripts/verify_product_security_evidence.py").resolve()
    spec = spec_from_file_location("verify_product_security_evidence", script_path)
    if spec is None or spec.loader is None:
        raise AssertionError("Unable to load evidence verifier script")
    module = module_from_spec(spec)
    spec.loader.exec_module(module)
    return module
