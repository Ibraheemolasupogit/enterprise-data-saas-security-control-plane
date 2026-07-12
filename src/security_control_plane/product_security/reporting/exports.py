"""Deterministic Product Security output exporters."""

import csv
import json
from pathlib import Path
from typing import Any

from pydantic import BaseModel


PRODUCT_SECURITY_SORT_PRIORITY = {"P0": 0, "P1": 1, "P2": 2, "P3": 3, "P4": 4}

PRODUCT_SECURITY_FINDING_FIELDS = [
    "finding_id",
    "fingerprint",
    "source_tool",
    "source_reference",
    "tool_category",
    "finding_type",
    "security_domain",
    "title",
    "scanner_severity",
    "normalised_severity",
    "risk_score",
    "priority",
    "application",
    "service",
    "repository",
    "component",
    "package_name",
    "package_version",
    "image",
    "resource",
    "endpoint",
    "file",
    "line",
    "cve",
    "cwe",
    "owasp_category",
    "internet_exposure",
    "environment",
    "squad",
    "security_champion",
    "technical_owner",
    "risk_owner",
    "remediation_owner",
    "lifecycle_status",
    "verification_status",
    "due_date",
    "remediation_sla_days",
    "exception_id",
    "exception_expiry",
    "residual_risk",
    "remediation_guidance",
]

PRODUCT_SECURITY_RISK_REGISTER_FIELDS = [
    "priority",
    "risk_score",
    "normalised_severity",
    "finding_id",
    "fingerprint",
    "duplicate_count",
    "source_tools",
    "source_tool",
    "source_reference",
    "title",
    "application",
    "service",
    "squad",
    "security_champion",
    "internet_exposure",
    "owasp_category",
    "cwe",
    "lifecycle_status",
    "verification_status",
    "due_date",
]

PRODUCT_SECURITY_REMEDIATION_FIELDS = [
    "finding_id",
    "fingerprint",
    "source_tool",
    "source_reference",
    "title",
    "priority",
    "risk_score",
    "normalised_severity",
    "application",
    "service",
    "squad",
    "remediation_owner",
    "lifecycle_status",
    "verification_status",
    "due_date",
    "sla_status",
    "remediation_guidance",
]

THREAT_MODEL_REGISTER_FIELDS = [
    "threat_id",
    "asset",
    "data_flow",
    "trust_boundary",
    "threat_category",
    "threat_scenario",
    "affected_component",
    "likelihood",
    "impact",
    "required_controls",
    "residual_risk",
    "owner",
    "squad",
    "application",
    "service",
    "status",
    "mapped_finding_id",
]

SQUAD_SCORECARD_FIELDS = [
    "squad",
    "security_champion",
    "application_count",
    "total_findings",
    "open_findings",
    "critical_high_findings",
    "overdue_findings",
    "mean_risk_score",
    "percentage_findings_with_owner",
    "verification_completion_rate",
]


def export_product_security_artifacts(
    output_dir: str | Path,
    normalised_findings: list[dict[str, Any]],
    risk_register: list[dict[str, Any]],
    remediation_register: list[dict[str, Any]],
    exception_register: list[dict[str, Any]],
    threat_model_register: list[dict[str, Any]],
    squad_scorecard: list[dict[str, Any]],
    overdue_findings: list[dict[str, Any]],
    control_coverage: list[dict[str, Any]],
) -> dict[str, Path]:
    """Write all deterministic Product Security output artifacts."""

    output_path = Path(output_dir)
    output_path.mkdir(parents=True, exist_ok=True)

    paths = {
        "normalised_findings_json": _write_json(
            output_path / "normalised-product-security-findings.json",
            normalised_findings,
        ),
        "normalised_findings_csv": _write_csv(
            output_path / "normalised-product-security-findings.csv",
            PRODUCT_SECURITY_FINDING_FIELDS,
            normalised_findings,
        ),
        "risk_register_json": _write_json(
            output_path / "product-security-risk-register.json",
            risk_register,
        ),
        "remediation_register_csv": _write_csv(
            output_path / "product-security-remediation-register.csv",
            PRODUCT_SECURITY_REMEDIATION_FIELDS,
            remediation_register,
        ),
        "security_exceptions_json": _write_json(
            output_path / "security-exceptions.json",
            exception_register,
        ),
        "threat_model_register_json": _write_json(
            output_path / "threat-model-risk-register.json",
            threat_model_register,
        ),
        "squad_scorecard_csv": _write_csv(
            output_path / "squad-security-scorecard.csv",
            SQUAD_SCORECARD_FIELDS,
            squad_scorecard,
        ),
        "overdue_findings_csv": _write_csv(
            output_path / "overdue-findings.csv",
            PRODUCT_SECURITY_REMEDIATION_FIELDS,
            overdue_findings,
        ),
        "control_coverage_json": _write_json(
            output_path / "product-security-control-coverage.json",
            control_coverage,
        ),
    }
    return paths


def sort_product_security_rows(rows: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Sort rows by priority, risk score descending, application, service, and finding ID."""

    return sorted(
        rows,
        key=lambda row: (
            PRODUCT_SECURITY_SORT_PRIORITY.get(str(row.get("priority") or "P4"), 9),
            -(int(row.get("risk_score") or 0)),
            str(row.get("application") or ""),
            str(row.get("service") or ""),
            str(row.get("finding_id") or row.get("threat_id") or ""),
        ),
    )


def _write_json(path: Path, payload: Any) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(
        json.dumps(_jsonable(payload), indent=2, sort_keys=True) + "\n",
        encoding="utf-8",
    )
    return path


def _write_csv(path: Path, fieldnames: list[str], rows: list[dict[str, Any]]) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("w", encoding="utf-8", newline="") as file:
        writer = csv.DictWriter(file, fieldnames=fieldnames, extrasaction="ignore")
        writer.writeheader()
        writer.writerows([{field: _csv_value(row.get(field)) for field in fieldnames} for row in rows])
    return path


def _jsonable(value: Any) -> Any:
    if isinstance(value, BaseModel):
        return value.model_dump(mode="json")
    if isinstance(value, list):
        return [_jsonable(item) for item in value]
    if isinstance(value, tuple):
        return [_jsonable(item) for item in value]
    if isinstance(value, dict):
        return {str(key): _jsonable(item) for key, item in value.items()}
    return value


def _csv_value(value: Any) -> Any:
    if isinstance(value, list | tuple):
        return "; ".join(str(item) for item in value)
    if isinstance(value, bool):
        return str(value).lower()
    return value
