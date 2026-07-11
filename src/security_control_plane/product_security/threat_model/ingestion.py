"""Offline ingestion for threat-model and secure design review risks."""

import json
from pathlib import Path
from typing import Any

from security_control_plane.product_security.models.threat_model import ThreatModelRisk


SUPPORTED_RECORD_KEYS = ("risks", "threats", "findings", "design_risks")


def load_threat_model_risks(path: str | Path) -> list[ThreatModelRisk]:
    """Load threat-model risks from a deterministic local JSON file."""

    return [_risk_from_record(record) for record in _load_records(path)]


def load_secure_design_review_risks(path: str | Path) -> list[ThreatModelRisk]:
    """Load secure design review risks from a deterministic local JSON file."""

    return [
        _risk_from_record(record, source_kind="secure_design_review")
        for record in _load_records(path)
    ]


def _load_records(path: str | Path) -> list[dict[str, Any]]:
    input_path = Path(path)
    if input_path.stat().st_size == 0:
        return []

    payload = json.loads(input_path.read_text(encoding="utf-8"))
    if isinstance(payload, list):
        records = payload
    elif isinstance(payload, dict):
        records = None
        for key in SUPPORTED_RECORD_KEYS:
            if key in payload:
                records = payload[key]
                break
        if records is None:
            raise ValueError(
                f"Unsupported threat-model payload structure in {input_path}; expected one of "
                f"{', '.join(SUPPORTED_RECORD_KEYS)}"
            )
    else:
        raise ValueError(f"Unsupported threat-model payload structure in {input_path}")

    if not isinstance(records, list):
        raise ValueError(f"Threat-model records in {input_path} must be a list")

    for index, item in enumerate(records):
        if not isinstance(item, dict):
            raise ValueError(f"Threat-model record at index {index} in {input_path} must be an object")
    return records


def _risk_from_record(
    record: dict[str, Any],
    source_kind: str = "threat_model",
) -> ThreatModelRisk:
    if "threat_id" in record:
        return ThreatModelRisk.model_validate(record)

    if source_kind == "secure_design_review" or record.get("source_tool") == "secure-design-review":
        return ThreatModelRisk.model_validate(
            {
                "threat_id": record.get("threat_id") or record.get("finding_id"),
                "asset": record.get("asset") or record.get("application") or "design-review-asset",
                "data_flow": record.get("data_flow"),
                "trust_boundary": record.get("trust_boundary"),
                "threat_category": record.get("threat_category")
                or record.get("finding_type")
                or "Secure Design Review",
                "threat_scenario": record.get("threat_scenario")
                or record.get("description")
                or record.get("title"),
                "affected_component": record.get("affected_component") or record.get("component"),
                "likelihood": record.get("likelihood") or _likelihood_from_severity(record),
                "impact": record.get("impact") or _impact_from_severity(record),
                "existing_controls": record.get("existing_controls")
                or record.get("existing_mitigations"),
                "required_controls": record.get("required_controls")
                or record.get("remediation_guidance")
                or "Document required secure design control",
                "residual_risk": record.get("residual_risk"),
                "owner": record.get("owner")
                or record.get("technical_owner")
                or record.get("remediation_owner"),
                "squad": record.get("squad"),
                "application": record.get("application"),
                "service": record.get("service"),
                "status": _threat_status_from_lifecycle(record.get("lifecycle_status")),
            }
        )

    return ThreatModelRisk.model_validate(record)


def _likelihood_from_severity(record: dict[str, Any]) -> str:
    severity = record.get("normalised_severity") or record.get("scanner_severity")
    if severity in {"Critical", "High"}:
        return "High"
    if severity == "Medium":
        return "Medium"
    return "Low"


def _impact_from_severity(record: dict[str, Any]) -> str:
    severity = record.get("normalised_severity") or record.get("scanner_severity")
    if severity in {"Critical", "High"}:
        return "High"
    if severity == "Medium":
        return "Medium"
    return "Low"


def _threat_status_from_lifecycle(lifecycle_status: str | None) -> str:
    if lifecycle_status in {"risk_accepted"}:
        return "accepted"
    if lifecycle_status in {"resolved", "verified"}:
        return "verified"
    if lifecycle_status == "closed":
        return "closed"
    if lifecycle_status in {"triaged", "assigned", "in_remediation"}:
        return "triaged"
    return "open"

