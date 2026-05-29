"""Tests for remediation SLA calculation."""

from datetime import date

from security_control_plane.models.finding import UnifiedFinding
from security_control_plane.remediation.sla_calculator import (
    calculate_due_date,
    calculate_sla_status,
    get_sla_target_days,
)


def _finding(status: str = "Open", due_date: str | None = "2026-06-15") -> UnifiedFinding:
    payload = {
        "finding_id": "SLA-001",
        "source": "test_source",
        "source_repo": "test-repo",
        "source_system": "Test System",
        "source_domain": "SaaS Security",
        "title": "SLA test finding",
        "severity": "High",
        "status": status,
        "risk_score": 70,
    }
    if due_date is not None:
        payload["due_date"] = due_date
    return UnifiedFinding.model_validate(payload)


def test_sla_target_days_by_severity() -> None:
    assert get_sla_target_days("Critical") == 7
    assert get_sla_target_days("High") == 14
    assert get_sla_target_days("Medium") == 30
    assert get_sla_target_days("Low") == 60
    assert get_sla_target_days("Info") == 90


def test_calculate_due_date_from_start_date_and_severity() -> None:
    assert calculate_due_date(date(2026, 5, 1), "High") == date(2026, 5, 15)


def test_sla_status_closed_for_remediated_findings() -> None:
    assert calculate_sla_status(_finding(status="Remediated"), today="2026-06-01") == "Closed"


def test_sla_status_no_due_date_when_missing() -> None:
    assert calculate_sla_status(_finding(due_date=None), today="2026-06-01") == "No Due Date"


def test_sla_status_overdue_for_past_due_date() -> None:
    assert calculate_sla_status(_finding(due_date="2026-05-31"), today="2026-06-01") == "Overdue"


def test_sla_status_due_soon_within_seven_days() -> None:
    assert calculate_sla_status(_finding(due_date="2026-06-07"), today="2026-06-01") == "Due Soon"


def test_sla_status_within_sla_when_more_than_seven_days_away() -> None:
    assert calculate_sla_status(_finding(due_date="2026-06-20"), today="2026-06-01") == "Within SLA"
