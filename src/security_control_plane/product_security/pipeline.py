"""Standalone offline Product Security artifact pipeline."""

import csv
from collections import Counter
from datetime import date, timedelta
from pathlib import Path
from typing import Any

from security_control_plane.product_security.config import get_product_security_sources
from security_control_plane.product_security.fingerprinting import (
    build_product_security_fingerprint,
    group_duplicate_findings,
)
from security_control_plane.product_security.models.finding import ProductSecurityFinding
from security_control_plane.product_security.models.threat_model import ThreatModelRisk
from security_control_plane.product_security.normalization.source_router import (
    adapter_for_source_tool,
    load_json_records,
)
from security_control_plane.product_security.reporting.exports import (
    PRODUCT_SECURITY_REMEDIATION_FIELDS,
    export_product_security_artifacts,
    sort_product_security_rows,
)
from security_control_plane.product_security.reporting.manifest import (
    build_product_security_evidence_manifest,
    write_product_security_evidence_manifest,
)
from security_control_plane.product_security.reporting.report_builder import (
    generate_product_security_reports,
)
from security_control_plane.product_security.scoring.contextual_risk import apply_contextual_risk
from security_control_plane.product_security.scoring.sla import apply_product_security_sla
from security_control_plane.product_security.threat_model.coverage import (
    calculate_threat_model_control_coverage,
)
from security_control_plane.product_security.threat_model.ingestion import (
    load_secure_design_review_risks,
    load_threat_model_risks,
)
from security_control_plane.product_security.threat_model.mapper import (
    map_threat_model_risks_to_findings,
)
from security_control_plane.utils.config_loader import load_yaml_config


DESIGN_SOURCE_TOOLS = {"threat-model", "secure-design-review"}
DEFAULT_BASE_DATE = date(2026, 7, 11)
DEFAULT_GENERATED_AT = "2026-07-11T00:00:00+00:00"


def run_product_security_pipeline(
    settings_path: str | Path = "config/product_security.yaml",
    output_dir: str | Path = "outputs/product_security",
    report_dir: str | Path = "reports/product_security",
    base_date: date | None = None,
) -> dict[str, Any]:
    """Generate deterministic offline Product Security outputs and reports."""

    settings_file = Path(settings_path)
    repo_root = settings_file.parent.parent if settings_file.parent.name == "config" else Path.cwd()
    evaluation_date = base_date or DEFAULT_BASE_DATE
    loaded = _load_product_security_inputs(settings_file, repo_root)
    findings = loaded["scanner_findings"] + loaded["design_findings"]
    enriched_findings = apply_product_security_sla(
        apply_contextual_risk(findings, as_of=evaluation_date),
        base_date=evaluation_date,
    )
    duplicate_groups = group_duplicate_findings(enriched_findings)

    normalised_rows = sort_product_security_rows(
        [_finding_row(finding, evaluation_date) for finding in enriched_findings]
    )
    risk_register = sort_product_security_rows(
        _build_risk_register(enriched_findings, duplicate_groups, evaluation_date)
    )
    remediation_register = sort_product_security_rows(
        [_remediation_row(finding, evaluation_date) for finding in enriched_findings]
    )
    exception_register = sort_product_security_rows(_build_exception_register(enriched_findings))
    threat_model_register = _build_threat_model_register(loaded["threat_risks"])
    squad_scorecard = _build_squad_scorecard(
        enriched_findings,
        evaluation_date,
        repo_root / "data/reference/security_champions_reference.csv",
    )
    overdue_findings = [
        row for row in remediation_register if row.get("sla_status") == "Overdue"
    ]
    control_coverage = _build_control_coverage(
        enriched_findings,
        loaded["threat_risks"],
        repo_root / "config/product_security_policy_mapping.yaml",
        repo_root / "data/reference/product_security_policy_reference.csv",
    )

    output_paths = export_product_security_artifacts(
        output_dir=output_dir,
        normalised_findings=normalised_rows,
        risk_register=risk_register,
        remediation_register=remediation_register,
        exception_register=exception_register,
        threat_model_register=threat_model_register,
        squad_scorecard=squad_scorecard,
        overdue_findings=overdue_findings,
        control_coverage=control_coverage,
    )

    report_context = _build_report_context(
        normalised_rows=normalised_rows,
        risk_register=risk_register,
        remediation_register=remediation_register,
        exception_register=exception_register,
        threat_model_register=threat_model_register,
        squad_scorecard=squad_scorecard,
        control_coverage=control_coverage,
        evaluation_date=evaluation_date,
    )
    report_paths = generate_product_security_reports(report_dir, report_context)

    manifest_path = Path(output_dir) / "product-security-evidence-manifest.json"
    manifest = build_product_security_evidence_manifest(
        output_paths=output_paths,
        report_paths=report_paths,
        generated_at=DEFAULT_GENERATED_AT,
        source_files=loaded["source_files"],
    )
    output_paths["evidence_manifest_json"] = write_product_security_evidence_manifest(
        manifest,
        manifest_path,
    )

    summary = {
        "pipeline": "product-security-offline-pipeline",
        "total_findings": len(enriched_findings),
        "risk_register_records": len(risk_register),
        "threat_model_risks": len(threat_model_register),
        "outputs_written": len(output_paths),
        "reports_written": len(report_paths),
        "output_dir": str(output_dir),
        "report_dir": str(report_dir),
    }
    print(
        "Product Security offline pipeline complete: "
        f"{summary['total_findings']} findings, "
        f"{summary['outputs_written']} outputs, "
        f"{summary['reports_written']} reports."
    )
    return {
        "summary": summary,
        "output_paths": output_paths,
        "report_paths": report_paths,
        "manifest": manifest,
        "normalised_findings": normalised_rows,
        "risk_register": risk_register,
        "remediation_register": remediation_register,
        "threat_model_register": threat_model_register,
        "squad_scorecard": squad_scorecard,
        "control_coverage": control_coverage,
    }


def _load_product_security_inputs(settings_file: Path, repo_root: Path) -> dict[str, Any]:
    scanner_findings: list[ProductSecurityFinding] = []
    design_findings: list[ProductSecurityFinding] = []
    threat_risks: list[ThreatModelRisk] = []
    source_files: list[Path] = []

    for source in get_product_security_sources(settings_file):
        source_tool = str(source.get("source_tool", ""))
        input_path = _resolve_path(repo_root, source.get("input_path"))
        source_files.append(input_path)
        if source_tool == "threat-model":
            risks = load_threat_model_risks(input_path)
            threat_risks.extend(risks)
            design_findings.extend(map_threat_model_risks_to_findings(risks))
            continue
        if source_tool == "secure-design-review":
            risks = load_secure_design_review_risks(input_path)
            threat_risks.extend(risks)
            design_findings.extend(
                map_threat_model_risks_to_findings(
                    risks,
                    source_tool="secure-design-review",
                )
            )
            continue

        adapter = adapter_for_source_tool(source_tool)
        scanner_findings.extend(adapter.normalise_records(load_json_records(input_path)))

    return {
        "scanner_findings": scanner_findings,
        "design_findings": design_findings,
        "threat_risks": threat_risks,
        "source_files": source_files,
    }


def _finding_row(finding: ProductSecurityFinding, evaluation_date: date) -> dict[str, Any]:
    payload = finding.model_dump(mode="json")
    payload["fingerprint"] = build_product_security_fingerprint(finding)
    payload["sla_status"] = _sla_status(finding, evaluation_date)
    return payload


def _build_risk_register(
    findings: list[ProductSecurityFinding],
    duplicate_groups: list[Any],
    evaluation_date: date,
) -> list[dict[str, Any]]:
    group_by_fingerprint = {group.fingerprint: group for group in duplicate_groups}
    rows = []
    for finding in findings:
        fingerprint = build_product_security_fingerprint(finding)
        group = group_by_fingerprint[fingerprint]
        row = _finding_row(finding, evaluation_date)
        row.update(
            {
                "duplicate_count": group.duplicate_count,
                "source_tools": list(group.source_tools),
            }
        )
        rows.append(row)
    return rows


def _remediation_row(finding: ProductSecurityFinding, evaluation_date: date) -> dict[str, Any]:
    row = _finding_row(finding, evaluation_date)
    return {field: row.get(field) for field in PRODUCT_SECURITY_REMEDIATION_FIELDS}


def _build_exception_register(findings: list[ProductSecurityFinding]) -> list[dict[str, Any]]:
    rows = []
    for finding in findings:
        if not finding.exception_id:
            continue
        rows.append(
            {
                "exception_id": finding.exception_id,
                "finding_id": finding.finding_id,
                "fingerprint": build_product_security_fingerprint(finding),
                "source_tool": finding.source_tool,
                "source_reference": finding.source_reference,
                "application": finding.application,
                "service": finding.service,
                "squad": finding.squad,
                "risk_owner": finding.risk_owner,
                "exception_expiry": finding.exception_expiry.isoformat()
                if finding.exception_expiry
                else None,
                "residual_risk": finding.residual_risk,
                "lifecycle_status": finding.lifecycle_status,
            }
        )
    return rows


def _build_threat_model_register(risks: list[ThreatModelRisk]) -> list[dict[str, Any]]:
    rows = []
    for risk in risks:
        row = risk.model_dump(mode="json")
        row["mapped_finding_id"] = risk.threat_id
        rows.append(row)
    return sorted(
        rows,
        key=lambda row: (
            str(row.get("application") or ""),
            str(row.get("service") or ""),
            str(row.get("threat_id") or ""),
        ),
    )


def _build_squad_scorecard(
    findings: list[ProductSecurityFinding],
    evaluation_date: date,
    champions_path: Path,
) -> list[dict[str, Any]]:
    champions = _read_reference_map(champions_path, "squad")
    squads = sorted({finding.squad or "Unassigned" for finding in findings} | set(champions))
    rows = []
    for squad in squads:
        squad_findings = [finding for finding in findings if (finding.squad or "Unassigned") == squad]
        champion = champions.get(squad, {}).get("security_champion")
        rows.append(
            {
                "squad": squad,
                "security_champion": champion,
                "application_count": len(
                    {finding.application for finding in squad_findings if finding.application}
                ),
                "total_findings": len(squad_findings),
                "open_findings": sum(
                    1 for finding in squad_findings if finding.lifecycle_status != "closed"
                ),
                "critical_high_findings": sum(
                    1
                    for finding in squad_findings
                    if finding.normalised_severity in {"Critical", "High"}
                ),
                "overdue_findings": sum(
                    1 for finding in squad_findings if _sla_status(finding, evaluation_date) == "Overdue"
                ),
                "mean_risk_score": _mean([finding.risk_score for finding in squad_findings]),
                "percentage_findings_with_owner": _percentage(
                    sum(1 for finding in squad_findings if finding.remediation_owner),
                    len(squad_findings),
                ),
                "verification_completion_rate": _percentage(
                    sum(
                        1
                        for finding in squad_findings
                        if finding.verification_status in {"passed", "not_required"}
                    ),
                    len(squad_findings),
                ),
            }
        )
    return rows


def _build_control_coverage(
    findings: list[ProductSecurityFinding],
    threat_risks: list[ThreatModelRisk],
    policy_mapping_path: Path,
    policy_reference_path: Path,
) -> list[dict[str, Any]]:
    mapping = load_yaml_config(policy_mapping_path)
    reference_rows = _read_csv_rows(policy_reference_path)
    reference_by_policy = {row.get("policy_id"): row for row in reference_rows}
    threat_coverage = calculate_threat_model_control_coverage(threat_risks)
    rows = []
    for policy in mapping.get("policy_mappings", []):
        applies_to = set(policy.get("applies_to", []))
        matching_findings = [finding for finding in findings if finding.tool_category in applies_to]
        reference = reference_by_policy.get(policy.get("policy_id"), {})
        row = {
            "secure_sdlc_control": policy.get("title"),
            "owasp_category": _joined_unique(finding.owasp_category for finding in matching_findings),
            "cwe": _joined_unique(finding.cwe for finding in matching_findings),
            "internal_policy": policy.get("policy_id"),
            "remediation_playbook": reference.get("framework_reference")
            or policy.get("framework_refs", {}).get("owasp_samm"),
            "finding_count": len(matching_findings),
            "coverage_status": "Covered" if matching_findings else "No Findings",
            "required_controls_coverage_percent": threat_coverage[
                "required_controls_coverage_percent"
            ],
            "owner_coverage_percent": threat_coverage["owner_coverage_percent"],
        }
        rows.append(row)
    return sorted(rows, key=lambda row: str(row.get("internal_policy") or ""))


def _build_report_context(
    normalised_rows: list[dict[str, Any]],
    risk_register: list[dict[str, Any]],
    remediation_register: list[dict[str, Any]],
    exception_register: list[dict[str, Any]],
    threat_model_register: list[dict[str, Any]],
    squad_scorecard: list[dict[str, Any]],
    control_coverage: list[dict[str, Any]],
    evaluation_date: date,
) -> dict[str, Any]:
    overdue = [row for row in remediation_register if row.get("sla_status") == "Overdue"]
    return {
        "summary": {
            "total_findings": len(normalised_rows),
            "open_findings": sum(
                1 for row in normalised_rows if row.get("lifecycle_status") != "closed"
            ),
            "critical_high_findings": sum(
                1
                for row in normalised_rows
                if row.get("normalised_severity") in {"Critical", "High"}
            ),
            "overdue_findings": len(overdue),
            "application_count": len({row.get("application") for row in normalised_rows}),
            "squad_count": len({row.get("squad") for row in normalised_rows}),
        },
        "highest_risk_findings": risk_register[:10],
        "internet_facing_critical_high": [
            row
            for row in risk_register
            if row.get("internet_exposure") is True
            and row.get("normalised_severity") in {"Critical", "High"}
        ],
        "overdue_findings": overdue,
        "expiring_exceptions": _expiring_exceptions(exception_register, evaluation_date),
        "repeated_vulnerability_categories": _group_count(normalised_rows, "finding_type"),
        "findings_by_application": _group_count(normalised_rows, "application"),
        "findings_by_squad": _group_count(normalised_rows, "squad"),
        "findings_by_source_tool": _group_count(normalised_rows, "source_tool"),
        "findings_by_owasp": _group_count(normalised_rows, "owasp_category"),
        "findings_by_cwe": _group_count(normalised_rows, "cwe"),
        "threat_model_risks_without_controls": [
            row for row in threat_model_register if not _has_text(row.get("required_controls"))
        ],
        "findings_awaiting_verification": [
            row for row in normalised_rows if row.get("verification_status") != "passed"
        ],
        "squad_scorecard": squad_scorecard,
        "risk_register": risk_register,
        "remediation_register": remediation_register,
        "control_coverage": control_coverage,
    }


def _sla_status(finding: ProductSecurityFinding, evaluation_date: date) -> str:
    if finding.lifecycle_status in {"closed", "verified"}:
        return "Closed"
    if finding.due_date is None:
        return "No Due Date"
    if finding.due_date < evaluation_date:
        return "Overdue"
    if finding.due_date <= evaluation_date + timedelta(days=7):
        return "Due Soon"
    return "Within SLA"


def _expiring_exceptions(rows: list[dict[str, Any]], evaluation_date: date) -> list[dict[str, Any]]:
    expiring = []
    for row in rows:
        expiry = row.get("exception_expiry")
        if not expiry:
            continue
        expiry_date = date.fromisoformat(str(expiry))
        if evaluation_date <= expiry_date <= evaluation_date + timedelta(days=30):
            expiring.append(row)
    return expiring


def _group_count(rows: list[dict[str, Any]], field_name: str) -> list[dict[str, Any]]:
    counts = Counter(str(row.get(field_name) or "Unassigned") for row in rows)
    return [
        {"value": value, "finding_count": count}
        for value, count in sorted(counts.items(), key=lambda item: (-item[1], item[0]))
    ]


def _resolve_path(repo_root: Path, path_value: Any) -> Path:
    if not path_value:
        raise ValueError("Product Security source requires input_path")
    path = Path(str(path_value))
    if path.is_absolute():
        return path
    return repo_root / path


def _read_reference_map(path: Path, key_field: str) -> dict[str, dict[str, str]]:
    return {row[key_field]: row for row in _read_csv_rows(path) if row.get(key_field)}


def _read_csv_rows(path: Path) -> list[dict[str, str]]:
    if not path.exists():
        return []
    with path.open("r", encoding="utf-8", newline="") as file:
        return list(csv.DictReader(file))


def _joined_unique(values: Any) -> str | None:
    joined = "; ".join(sorted({str(value) for value in values if value}))
    return joined or None


def _mean(values: list[int]) -> float:
    if not values:
        return 0.0
    return round(sum(values) / len(values), 2)


def _percentage(numerator: int, denominator: int) -> float:
    if denominator == 0:
        return 0.0
    return round((numerator / denominator) * 100, 2)


def _has_text(value: Any) -> bool:
    return value is not None and str(value).strip() != ""


def main() -> None:
    """Run the standalone Product Security pipeline from the command line."""

    run_product_security_pipeline()


if __name__ == "__main__":
    main()
