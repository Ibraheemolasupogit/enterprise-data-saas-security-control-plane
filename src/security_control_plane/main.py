"""Offline pipeline orchestration for the security control plane."""

from pathlib import Path
from typing import Any

from security_control_plane.compliance.control_mapper import build_control_mapping_summary
from security_control_plane.ingestion.source_router import load_offline_sources
from security_control_plane.models.finding import UnifiedFinding
from security_control_plane.normalization.schema_normalizer import normalise_routed_findings
from security_control_plane.remediation.remediation_tracker import build_remediation_tracker
from security_control_plane.remediation.sla_calculator import calculate_sla_status
from security_control_plane.reporting.csv_exporter import (
    export_control_mapping_summary_csv,
    export_remediation_tracker_csv,
    export_risk_score_summary_csv,
    export_unified_findings_csv,
)
from security_control_plane.reporting.json_exporter import export_unified_findings_json
from security_control_plane.reporting.markdown_reporter import generate_markdown_reports
from security_control_plane.scoring.evidence_scorer import calculate_evidence_completeness_score
from security_control_plane.scoring.risk_scorer import (
    build_risk_score_summary_rows,
    build_risk_summary,
)
from security_control_plane.storage.database import (
    create_database_engine,
    create_session_factory,
    initialise_database,
)
from security_control_plane.storage.repository import delete_all_findings, save_findings
from security_control_plane.utils.config_loader import load_yaml_config
from security_control_plane.validation.finding_validator import validate_findings


def run_pipeline(
    settings_path: str | Path = "config/settings.yaml",
    output_dir: str | Path | None = None,
    database_url: str | None = None,
) -> dict[str, Any]:
    """Run the offline local pipeline end to end."""

    settings_file = Path(settings_path)
    settings = load_yaml_config(settings_file)
    project_settings = settings.get("project", {})
    resolved_output_dir = Path(output_dir or project_settings.get("output_dir", "outputs"))
    resolved_database_url = database_url or _database_url_from_settings(project_settings)

    routed_findings = load_offline_sources(settings_file)
    normalised_findings = normalise_routed_findings(routed_findings)
    validated_findings = validate_findings(normalised_findings)
    enriched_findings = enrich_findings(validated_findings, environment=project_settings.get("environment"))

    risk_summary = build_risk_summary(enriched_findings)
    risk_score_summary = build_risk_score_summary_rows(enriched_findings)
    control_mapping_summary = build_control_mapping_summary(enriched_findings)
    remediation_tracker = build_remediation_tracker(enriched_findings)

    engine = create_database_engine(resolved_database_url)
    _ensure_sqlite_parent_exists(resolved_database_url)
    initialise_database(engine)
    session_factory = create_session_factory(engine)
    with session_factory() as session:
        delete_all_findings(session)
        saved_records = save_findings(session, enriched_findings)

    exported_files = [
        export_unified_findings_json(enriched_findings, resolved_output_dir),
        export_unified_findings_csv(enriched_findings, resolved_output_dir),
        export_risk_score_summary_csv(risk_score_summary, resolved_output_dir),
        export_control_mapping_summary_csv(control_mapping_summary, resolved_output_dir),
        export_remediation_tracker_csv(remediation_tracker, resolved_output_dir),
    ]

    run_summary = {
        "settings_path": str(settings_file),
        "database_url": resolved_database_url,
        "output_dir": str(resolved_output_dir),
        "finding_count": len(enriched_findings),
        "saved_finding_count": len(saved_records),
        "risk_summary": risk_summary,
        "risk_score_summary": risk_score_summary,
        "control_mapping_summary": control_mapping_summary,
        "remediation_tracker": remediation_tracker,
        "exported_files": [str(path) for path in exported_files],
    }
    generated_reports = generate_markdown_reports(
        findings=enriched_findings,
        risk_summary=risk_summary,
        risk_score_summary=risk_score_summary,
        control_mapping_summary=control_mapping_summary,
        remediation_tracker=remediation_tracker,
        report_paths=_report_paths_from_settings(settings),
        project_name=str(project_settings.get("name", "enterprise-data-saas-security-control-plane")),
        scan_summary=run_summary,
    )
    run_summary["generated_reports"] = {
        report_name: str(path) for report_name, path in generated_reports.items()
    }
    run_summary["exported_files"].extend(str(path) for path in generated_reports.values())
    print_run_summary(run_summary)
    return run_summary


def enrich_findings(findings: list[UnifiedFinding], environment: str | None = None) -> list[UnifiedFinding]:
    """Apply evidence and remediation enrichment to validated findings."""

    enriched = []
    for finding in findings:
        evidence_score = calculate_evidence_completeness_score(finding)
        sla_status = calculate_sla_status(finding)
        enriched.append(
            finding.model_copy(
                update={
                    "evidence_completeness_score": evidence_score,
                    "sla_status": sla_status,
                    "remediation_owner": getattr(finding, "remediation_owner", None)
                    or finding.owner
                    or "Unassigned",
                    "environment": environment,
                }
            )
        )
    return enriched


def print_run_summary(run_summary: dict[str, Any]) -> None:
    """Print a concise pipeline run summary."""

    risk_summary = run_summary["risk_summary"]
    print("Offline security control plane pipeline completed successfully.")
    print(f"Findings processed: {run_summary['finding_count']}")
    print(f"Findings saved: {run_summary['saved_finding_count']}")
    print(f"Average risk score: {risk_summary['average_risk_score']}")
    print(f"Risk rating: {risk_summary['risk_rating']}")
    print(f"Output directory: {run_summary['output_dir']}")
    if run_summary.get("generated_reports"):
        print(f"Markdown reports generated: {len(run_summary['generated_reports'])}")


def _database_url_from_settings(project_settings: dict[str, Any]) -> str:
    database_url = project_settings.get("database_url")
    if database_url:
        return str(database_url)

    storage_path = project_settings.get("storage_path")
    if storage_path:
        return f"sqlite:///{storage_path}"

    return "sqlite:///data/local/security_control_plane.sqlite"


def _ensure_sqlite_parent_exists(database_url: str) -> None:
    if not database_url.startswith("sqlite:///"):
        return

    database_path = database_url.removeprefix("sqlite:///")
    if database_path == ":memory:":
        return

    Path(database_path).parent.mkdir(parents=True, exist_ok=True)


def _report_paths_from_settings(settings: dict[str, Any]) -> dict[str, Path]:
    reports_settings = settings.get("reports", {})
    return {
        "executive_summary": Path(
            reports_settings.get("executive_summary_path", "reports/executive_summary.md")
        ),
        "technical_report": Path(
            reports_settings.get("technical_report_path", "reports/technical_report.md")
        ),
        "remediation_plan": Path(
            reports_settings.get("remediation_plan_path", "reports/remediation_plan.md")
        ),
        "compliance_evidence_pack": Path(
            reports_settings.get(
                "compliance_evidence_pack_path",
                "reports/compliance_evidence_pack.md",
            )
        ),
    }
