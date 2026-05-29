"""Repository functions for persisted unified findings."""

import json
from typing import Any, Iterable

from sqlalchemy import delete, select
from sqlalchemy.orm import Session

from security_control_plane.models.finding import UnifiedFinding
from security_control_plane.storage.schema import FindingRecord


def save_findings(session: Session, findings: Iterable[UnifiedFinding]) -> list[FindingRecord]:
    """Persist a batch of findings and commit once for the batch."""

    records = [_record_from_finding(finding) for finding in findings]
    session.add_all(records)
    session.commit()
    for record in records:
        session.refresh(record)
    return records


def get_all_findings(session: Session) -> list[FindingRecord]:
    """Return all persisted findings."""

    return list(session.scalars(select(FindingRecord).order_by(FindingRecord.finding_id)).all())


def get_finding_by_id(session: Session, finding_id: str) -> FindingRecord | None:
    """Return one persisted finding by external finding_id."""

    return session.scalar(select(FindingRecord).where(FindingRecord.finding_id == finding_id))


def delete_all_findings(session: Session) -> None:
    """Delete all persisted findings."""

    session.execute(delete(FindingRecord))
    session.commit()


def _record_from_finding(finding: UnifiedFinding) -> FindingRecord:
    evidence = _finding_value(finding, "evidence")

    return FindingRecord(
        finding_id=finding.finding_id,
        source_system=finding.source_system,
        source_repo=finding.source_repo,
        source_domain=finding.source_domain,
        title=finding.title,
        description=finding.description,
        resource_type=_finding_value(finding, "resource_type"),
        resource_name=_finding_value(finding, "resource_name"),
        resource_id=_finding_value(finding, "resource_id"),
        category=finding.category,
        severity=finding.severity,
        risk_score=finding.risk_score,
        cis_control=_finding_value(finding, "cis_control"),
        nist_category=_finding_value(finding, "nist_category"),
        iso_domain=_finding_value(finding, "iso_domain"),
        evidence_json=_serialise_evidence(evidence),
        recommendation=_finding_value(finding, "recommendation"),
        remediation_owner=_finding_value(finding, "remediation_owner") or finding.owner,
        status=finding.status,
        due_date=_finding_value(finding, "due_date"),
        sla_status=_finding_value(finding, "sla_status"),
        evidence_completeness_score=_finding_value(finding, "evidence_completeness_score"),
        scan_id=_finding_value(finding, "scan_id"),
        environment=_finding_value(finding, "environment"),
    )


def _finding_value(finding: UnifiedFinding, field_name: str) -> Any:
    return getattr(finding, field_name, None)


def _serialise_evidence(evidence: Any) -> str | None:
    if evidence is None:
        return None
    return json.dumps(evidence, sort_keys=True)
