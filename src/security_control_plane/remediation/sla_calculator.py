"""Remediation SLA calculation helpers."""

from datetime import date, datetime, timedelta
from typing import Any

from security_control_plane.models.finding import UnifiedFinding


SLA_TARGET_DAYS = {
    "Critical": 7,
    "High": 14,
    "Medium": 30,
    "Low": 60,
    "Info": 90,
}


def get_sla_target_days(severity: str) -> int:
    """Return the remediation SLA target in days for a severity."""

    return SLA_TARGET_DAYS[severity]


def calculate_due_date(start_date: date | datetime | str, severity: str) -> date:
    """Calculate a due date from a start date and severity."""

    return _parse_date(start_date) + timedelta(days=get_sla_target_days(severity))


def calculate_sla_status(finding: UnifiedFinding, today: date | datetime | str | None = None) -> str:
    """Calculate SLA status for a unified finding."""

    if finding.status == "Remediated":
        return "Closed"

    due_date_value = getattr(finding, "due_date", None)
    if not due_date_value:
        return "No Due Date"

    due_date = _parse_date(due_date_value)
    current_date = _parse_date(today) if today else date.today()

    if due_date < current_date:
        return "Overdue"
    if due_date <= current_date + timedelta(days=7):
        return "Due Soon"
    return "Within SLA"


def _parse_date(value: Any) -> date:
    if isinstance(value, datetime):
        return value.date()
    if isinstance(value, date):
        return value
    if isinstance(value, str):
        return date.fromisoformat(value)
    raise TypeError(f"Unsupported date value: {value!r}")
