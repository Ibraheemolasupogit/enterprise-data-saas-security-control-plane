"""Tests for markdown report generation."""

from pathlib import Path

from security_control_plane.models.finding import UnifiedFinding
from security_control_plane.reporting.markdown_reporter import generate_markdown_reports
from security_control_plane.scoring.risk_scorer import build_risk_score_summary_rows, build_risk_summary


def _finding() -> UnifiedFinding:
    return UnifiedFinding.model_validate(
        {
            "finding_id": "REPORT-001",
            "source": "test_source",
            "source_repo": "test-repo",
            "source_system": "Test System",
            "source_domain": "SaaS Security",
            "title": "Report finding",
            "severity": "High",
            "status": "Open",
            "risk_score": 80,
            "category": "administrative_access",
            "cis_control": "CIS-1.1",
            "nist_category": "PR.AC",
            "iso_domain": "Access Control",
            "evidence_completeness_score": 40,
            "recommendation": "Review administrative access.",
            "remediation_owner": "security-owner",
            "sla_status": "Overdue",
        }
    )


def _report_paths(report_dir: Path) -> dict[str, Path]:
    return {
        "executive_summary": report_dir / "executive_summary.md",
        "technical_report": report_dir / "technical_report.md",
        "remediation_plan": report_dir / "remediation_plan.md",
        "compliance_evidence_pack": report_dir / "compliance_evidence_pack.md",
    }


def test_rendering_each_markdown_report_at_expected_paths(tmp_path) -> None:
    finding = _finding()
    findings = [finding]
    risk_summary = build_risk_summary(findings)
    risk_score_summary = build_risk_score_summary_rows(findings)
    control_mapping_summary = [
        {
            "cis_control": "CIS-1.1",
            "nist_category": "PR.AC",
            "iso_domain": "Access Control",
            "severity": "High",
            "finding_count": 1,
            "average_risk_score": 80,
        }
    ]
    remediation_tracker = [
        {
            "finding_id": "REPORT-001",
            "title": "Report finding",
            "severity": "High",
            "risk_score": 80,
            "remediation_owner": "security-owner",
            "status": "Open",
            "due_date": "",
            "sla_status": "Overdue",
            "recommendation": "Review administrative access.",
        }
    ]

    generated = generate_markdown_reports(
        findings=findings,
        risk_summary=risk_summary,
        risk_score_summary=risk_score_summary,
        control_mapping_summary=control_mapping_summary,
        remediation_tracker=remediation_tracker,
        report_paths=_report_paths(tmp_path),
        project_name="test-project",
        scan_summary={"finding_count": 1, "saved_finding_count": 1, "output_dir": "outputs"},
    )

    assert set(generated) == {
        "executive_summary",
        "technical_report",
        "remediation_plan",
        "compliance_evidence_pack",
    }
    for path in generated.values():
        assert path.exists()
        assert path.read_text(encoding="utf-8").startswith("#")


def test_executive_summary_includes_key_metrics(tmp_path) -> None:
    finding = _finding()

    generate_markdown_reports(
        findings=[finding],
        risk_summary=build_risk_summary([finding]),
        risk_score_summary=build_risk_score_summary_rows([finding]),
        control_mapping_summary=[],
        remediation_tracker=[],
        report_paths=_report_paths(tmp_path),
        project_name="test-project",
    )

    executive_summary = (tmp_path / "executive_summary.md").read_text(encoding="utf-8")

    assert "Total Findings" in executive_summary
    assert "Open Findings" in executive_summary
    assert "Average Risk Score" in executive_summary
    assert "| High Findings | 1 |" in executive_summary


def test_compliance_evidence_pack_includes_framework_sections(tmp_path) -> None:
    generate_markdown_reports(
        findings=[_finding()],
        risk_summary=build_risk_summary([_finding()]),
        risk_score_summary=build_risk_score_summary_rows([_finding()]),
        control_mapping_summary=[
            {
                "cis_control": "CIS-1.1",
                "nist_category": "PR.AC",
                "iso_domain": "Access Control",
                "severity": "High",
                "finding_count": 1,
                "average_risk_score": 80,
            }
        ],
        remediation_tracker=[],
        report_paths=_report_paths(tmp_path),
        project_name="test-project",
    )

    evidence_pack = (tmp_path / "compliance_evidence_pack.md").read_text(encoding="utf-8")

    assert "## CIS Control Mapping Summary" in evidence_pack
    assert "## NIST Category Mapping Summary" in evidence_pack
    assert "## ISO Domain Mapping Summary" in evidence_pack
    assert "offline sample data" in evidence_pack


def test_reports_handle_empty_data_gracefully(tmp_path) -> None:
    generated = generate_markdown_reports(
        findings=[],
        risk_summary={},
        risk_score_summary=[],
        control_mapping_summary=[],
        remediation_tracker=[],
        report_paths=_report_paths(tmp_path),
        project_name="empty-project",
    )

    assert "No findings" in generated["technical_report"].read_text(encoding="utf-8")
    assert "No data" in generated["executive_summary"].read_text(encoding="utf-8")
    assert "No remediation items" in generated["remediation_plan"].read_text(encoding="utf-8")
