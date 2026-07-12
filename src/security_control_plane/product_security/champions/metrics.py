"""Pure helper functions for Security Champions and squad ownership metrics."""

from collections import Counter
from typing import Any

import pandas as pd


RecordInput = list[dict[str, Any]] | pd.DataFrame


def calculate_security_champion_coverage(scorecard_records: RecordInput) -> float:
    """Return percentage of squads with a named security champion."""

    records = _to_records(scorecard_records)
    if not records:
        return 0.0
    covered = sum(1 for record in records if _has_text(record.get("security_champion")))
    return _percentage(covered, len(records))


def calculate_findings_by_squad(findings_records: RecordInput) -> dict[str, int]:
    """Return finding counts by squad."""

    return _count_by(_to_records(findings_records), "squad")


def calculate_overdue_findings_by_squad(findings_records: RecordInput) -> dict[str, int]:
    """Return overdue finding counts by squad."""

    records = [
        record for record in _to_records(findings_records) if record.get("sla_status") == "Overdue"
    ]
    return _count_by(records, "squad")


def calculate_open_critical_high_by_squad(findings_records: RecordInput) -> dict[str, int]:
    """Return open Critical/High finding counts by squad."""

    records = []
    for record in _to_records(findings_records):
        severity = record.get("normalised_severity") or record.get("severity")
        lifecycle = record.get("lifecycle_status") or record.get("status")
        if severity in {"Critical", "High"} and lifecycle not in {"closed", "Closed", "Remediated"}:
            records.append(record)
    return _count_by(records, "squad")


def calculate_owner_assignment_rate(findings_records: RecordInput) -> float:
    """Return percentage of findings with a named remediation owner."""

    records = _to_records(findings_records)
    if not records:
        return 0.0
    assigned = sum(1 for record in records if _has_text(record.get("remediation_owner")))
    return _percentage(assigned, len(records))


def calculate_verification_completion_rate(findings_records: RecordInput) -> float:
    """Return percentage of findings verified or marked as not requiring verification."""

    records = _to_records(findings_records)
    if not records:
        return 0.0
    completed = sum(
        1
        for record in records
        if record.get("verification_status") in {"passed", "not_required"}
    )
    return _percentage(completed, len(records))


def find_squads_without_security_champions(scorecard_records: RecordInput) -> list[str]:
    """Return squads without a named security champion."""

    return sorted(
        str(record.get("squad") or "Unassigned")
        for record in _to_records(scorecard_records)
        if not _has_text(record.get("security_champion"))
    )


def find_repeated_vulnerability_categories(findings_records: RecordInput) -> dict[str, int]:
    """Return finding categories that appear more than once."""

    counts = _count_by(_to_records(findings_records), "finding_type")
    return {category: count for category, count in counts.items() if count > 1}


def _to_records(records: RecordInput) -> list[dict[str, Any]]:
    if isinstance(records, pd.DataFrame):
        return records.fillna("").to_dict(orient="records")
    return [dict(record) for record in records]


def _count_by(records: list[dict[str, Any]], field_name: str) -> dict[str, int]:
    counts = Counter(str(record.get(field_name) or "Unassigned") for record in records)
    return dict(sorted(counts.items(), key=lambda item: (-item[1], item[0])))


def _percentage(numerator: int, denominator: int) -> float:
    if denominator == 0:
        return 0.0
    return round((numerator / denominator) * 100, 2)


def _has_text(value: Any) -> bool:
    return value is not None and str(value).strip() != ""
