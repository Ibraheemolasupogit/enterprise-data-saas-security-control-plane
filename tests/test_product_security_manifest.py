"""Tests for Product Security evidence manifests."""

import json
from datetime import date
from pathlib import Path

from security_control_plane.product_security.pipeline import run_product_security_pipeline
from security_control_plane.product_security.reporting.manifest import (
    build_product_security_evidence_manifest,
    calculate_file_checksum,
    write_product_security_evidence_manifest,
)


def test_calculate_file_checksum_is_stable_for_deterministic_artifact(tmp_path: Path) -> None:
    artifact = tmp_path / "artifact.json"
    artifact.write_text('{"records":[1,2,3]}\n', encoding="utf-8")

    assert calculate_file_checksum(artifact) == calculate_file_checksum(artifact)


def test_manifest_includes_checksums_and_record_counts(tmp_path: Path) -> None:
    output_dir = tmp_path / "outputs"
    report_dir = tmp_path / "reports"

    run_product_security_pipeline(
        output_dir=output_dir,
        report_dir=report_dir,
        base_date=date(2026, 7, 11),
    )

    manifest = json.loads(
        (output_dir / "product-security-evidence-manifest.json").read_text(encoding="utf-8")
    )

    assert manifest["pipeline_name"] == "product-security-offline-pipeline"
    assert manifest["generated_at"] == "2026-07-11T00:00:00+00:00"
    assert manifest["source_files_used"]
    assert all(row["checksum"] for row in manifest["artifacts"])
    assert any(
        row["artifact_type"] == "normalised_findings_json" and row["record_count"] == 9
        for row in manifest["artifacts"]
    )


def test_manifest_writer_creates_expected_path(tmp_path: Path) -> None:
    artifact = tmp_path / "artifact.csv"
    artifact.write_text("id\n1\n", encoding="utf-8")
    manifest = build_product_security_evidence_manifest(
        output_paths={"artifact_csv": artifact},
        report_paths={},
        generated_at="2026-07-11T00:00:00+00:00",
        source_files=["data/input/sast_findings.json"],
    )

    output_path = write_product_security_evidence_manifest(manifest, tmp_path / "manifest.json")

    assert output_path.exists()
    payload = json.loads(output_path.read_text(encoding="utf-8"))
    assert payload["artifacts"][0]["record_count"] == 1
    assert payload["source_files_used"] == ["data/input/sast_findings.json"]
