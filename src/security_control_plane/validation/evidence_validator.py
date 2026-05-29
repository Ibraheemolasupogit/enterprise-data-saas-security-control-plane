"""Evidence completeness validation helpers."""

from typing import Any

from security_control_plane.models.finding import UnifiedFinding


def evidence_completeness_checks(finding: UnifiedFinding) -> dict[str, bool]:
    """Return evidence completeness checks for a finding."""

    return {
        "evidence_exists": _has_value(_finding_value(finding, "evidence"))
        or _has_value(_finding_value(finding, "evidence_status")),
        "resource_id_exists": _has_meaningful_value(_finding_value(finding, "resource_id"), "Unknown"),
        "recommendation_exists": _has_value(_finding_value(finding, "recommendation")),
        "control_mapping_exists": _has_value(finding.control_id),
        "remediation_owner_exists": _has_meaningful_value(
            _finding_value(finding, "remediation_owner") or finding.owner,
            "Unassigned",
        ),
    }


def missing_evidence_fields(finding: UnifiedFinding) -> list[str]:
    """Return the names of incomplete evidence checks."""

    return [field for field, passed in evidence_completeness_checks(finding).items() if not passed]


def _finding_value(finding: UnifiedFinding, field_name: str) -> Any:
    return getattr(finding, field_name, None)


def _has_value(value: Any) -> bool:
    return value is not None and str(value).strip() != ""


def _has_meaningful_value(value: Any, invalid_value: str) -> bool:
    return _has_value(value) and str(value).strip().lower() != invalid_value.lower()
