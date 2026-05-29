"""Validation helpers for unified findings."""

from typing import Any

from pydantic import ValidationError

from security_control_plane.models.finding import UnifiedFinding


def validate_finding(payload: UnifiedFinding | dict[str, Any]) -> UnifiedFinding:
    """Validate a finding payload against the UnifiedFinding schema."""

    if isinstance(payload, UnifiedFinding):
        return UnifiedFinding.model_validate(payload.model_dump())
    return UnifiedFinding.model_validate(payload)


def validate_findings(payloads: list[UnifiedFinding | dict[str, Any]]) -> list[UnifiedFinding]:
    """Validate a collection of finding payloads."""

    return [validate_finding(payload) for payload in payloads]


def validation_error_messages(payload: dict[str, Any]) -> list[str]:
    """Return Pydantic validation error messages for caller-friendly reporting."""

    try:
        validate_finding(payload)
    except ValidationError as exc:
        return [error["msg"] for error in exc.errors()]
    return []
