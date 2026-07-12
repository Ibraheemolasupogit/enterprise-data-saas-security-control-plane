"""Tests for Product Security Security Champions metrics."""

import pandas as pd

from security_control_plane.product_security.champions.metrics import (
    calculate_findings_by_squad,
    calculate_open_critical_high_by_squad,
    calculate_overdue_findings_by_squad,
    calculate_owner_assignment_rate,
    calculate_security_champion_coverage,
    calculate_verification_completion_rate,
    find_repeated_vulnerability_categories,
    find_squads_without_security_champions,
)


def _findings() -> list[dict[str, object]]:
    return [
        {
            "finding_id": "F-1",
            "squad": "identity-platform",
            "normalised_severity": "Critical",
            "lifecycle_status": "detected",
            "sla_status": "Overdue",
            "remediation_owner": "identity-platform",
            "verification_status": "not_started",
            "finding_type": "broken_access_control",
        },
        {
            "finding_id": "F-2",
            "squad": "identity-platform",
            "normalised_severity": "High",
            "lifecycle_status": "closed",
            "sla_status": "Closed",
            "remediation_owner": "",
            "verification_status": "passed",
            "finding_type": "broken_access_control",
        },
        {
            "finding_id": "F-3",
            "squad": "data-access",
            "normalised_severity": "Medium",
            "lifecycle_status": "in_remediation",
            "sla_status": "Within SLA",
            "remediation_owner": "data-access",
            "verification_status": "not_required",
            "finding_type": "vulnerable_dependency",
        },
    ]


def test_security_champion_coverage_percentage() -> None:
    scorecard = [
        {"squad": "identity-platform", "security_champion": "champion@example.invalid"},
        {"squad": "data-access", "security_champion": ""},
    ]

    assert calculate_security_champion_coverage(scorecard) == 50.0


def test_squads_without_security_champions_are_surfaced() -> None:
    scorecard = pd.DataFrame(
        [
            {"squad": "identity-platform", "security_champion": "champion@example.invalid"},
            {"squad": "data-access", "security_champion": ""},
        ]
    )

    assert find_squads_without_security_champions(scorecard) == ["data-access"]


def test_findings_by_squad() -> None:
    assert calculate_findings_by_squad(_findings()) == {
        "identity-platform": 2,
        "data-access": 1,
    }


def test_overdue_findings_by_squad() -> None:
    assert calculate_overdue_findings_by_squad(_findings()) == {"identity-platform": 1}


def test_open_critical_high_by_squad() -> None:
    assert calculate_open_critical_high_by_squad(_findings()) == {"identity-platform": 1}


def test_owner_assignment_rate() -> None:
    assert calculate_owner_assignment_rate(_findings()) == 66.67


def test_verification_completion_rate() -> None:
    assert calculate_verification_completion_rate(_findings()) == 66.67


def test_repeated_vulnerability_categories() -> None:
    assert find_repeated_vulnerability_categories(_findings()) == {
        "broken_access_control": 2
    }


def test_empty_data_handling() -> None:
    assert calculate_security_champion_coverage([]) == 0.0
    assert calculate_findings_by_squad([]) == {}
    assert calculate_overdue_findings_by_squad([]) == {}
    assert calculate_open_critical_high_by_squad([]) == {}
    assert calculate_owner_assignment_rate([]) == 0.0
    assert calculate_verification_completion_rate([]) == 0.0
    assert find_squads_without_security_champions([]) == []
    assert find_repeated_vulnerability_categories([]) == {}
