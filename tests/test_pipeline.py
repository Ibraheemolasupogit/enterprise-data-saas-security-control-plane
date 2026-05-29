"""Tests for offline pipeline orchestration and CLI import."""

import json
from pathlib import Path

from security_control_plane.cli import app
from security_control_plane.main import run_pipeline
from security_control_plane.storage.database import create_database_engine, create_session_factory
from security_control_plane.storage.repository import get_all_findings


ROOT = Path(__file__).resolve().parents[1]


def test_cli_app_import_smoke() -> None:
    assert app.registered_commands


def test_pipeline_orchestration_uses_temporary_outputs_and_sqlite(tmp_path) -> None:
    database_path = tmp_path / "pipeline.sqlite"
    output_dir = tmp_path / "outputs"
    report_dir = tmp_path / "reports"
    settings_path = tmp_path / "settings.yaml"
    settings_path.write_text(
        "\n".join(
            [
                "project:",
                "  name: test-control-plane",
                "  environment: test",
                f"  database_url: sqlite:///{database_path}",
                f"  output_dir: {output_dir}",
                "runtime:",
                "  use_offline_samples_only: true",
                "  external_api_access_enabled: false",
                "reports:",
                f"  executive_summary_path: {report_dir / 'executive_summary.md'}",
                f"  technical_report_path: {report_dir / 'technical_report.md'}",
                f"  remediation_plan_path: {report_dir / 'remediation_plan.md'}",
                f"  compliance_evidence_pack_path: {report_dir / 'compliance_evidence_pack.md'}",
                "offline_sources:",
                "  - source: saas_posture",
                f"    input_path: {ROOT / 'data/input/saas_findings.json'}",
                "  - source: snowflake_security",
                f"    input_path: {ROOT / 'data/input/snowflake_findings.json'}",
                "  - source: iam_governance",
                f"    input_path: {ROOT / 'data/input/iam_findings.json'}",
            ]
        ),
        encoding="utf-8",
    )

    summary = run_pipeline(settings_path=settings_path)

    assert summary["finding_count"] == 3
    assert summary["saved_finding_count"] == 3
    assert sorted(Path(path).name for path in summary["exported_files"]) == [
        "compliance_evidence_pack.md",
        "control_mapping_summary.csv",
        "executive_summary.md",
        "remediation_plan.md",
        "remediation_tracker.csv",
        "risk_score_summary.csv",
        "technical_report.md",
        "unified_findings.csv",
        "unified_findings.json",
    ]
    assert set(summary["generated_reports"]) == {
        "executive_summary",
        "technical_report",
        "remediation_plan",
        "compliance_evidence_pack",
    }
    assert (output_dir / "unified_findings.json").exists()

    exported_findings = json.loads((output_dir / "unified_findings.json").read_text(encoding="utf-8"))
    assert [finding["finding_id"] for finding in exported_findings] == ["SAAS-001", "SNOW-001", "IAM-001"]
    assert all("evidence_completeness_score" in finding for finding in exported_findings)

    engine = create_database_engine(f"sqlite:///{database_path}")
    session_factory = create_session_factory(engine)
    with session_factory() as session:
        records = get_all_findings(session)

    assert len(records) == 3
