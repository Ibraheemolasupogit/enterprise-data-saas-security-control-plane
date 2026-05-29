"""Tests for storage repository behaviour."""

import json

from sqlalchemy import inspect

from security_control_plane.models.finding import UnifiedFinding
from security_control_plane.storage.database import (
    create_database_engine,
    create_in_memory_database,
    create_session_factory,
    initialise_database,
)
from security_control_plane.storage.repository import (
    delete_all_findings,
    get_all_findings,
    get_finding_by_id,
    save_findings,
)


def _finding(finding_id: str = "STORE-001") -> UnifiedFinding:
    return UnifiedFinding.model_validate(
        {
            "finding_id": finding_id,
            "source": "test_source",
            "source_repo": "test-repo",
            "source_system": "Test System",
            "source_domain": "SaaS Security",
            "title": "Storage test finding",
            "description": "Storage test description",
            "severity": "High",
            "status": "Open",
            "risk_score": 72,
            "category": "administrative_access",
            "resource_type": "user",
            "resource_name": "Test Admin",
            "resource_id": "user-123",
            "cis_control": "CIS-1.1",
            "nist_category": "PR.AC",
            "iso_domain": "Access Control",
            "evidence": {"path": "evidence.json", "status": "partial"},
            "recommendation": "Remove excessive access.",
            "remediation_owner": "security-owner",
            "due_date": "2026-06-15",
            "sla_status": "Within SLA",
            "evidence_completeness_score": 80,
            "scan_id": "scan-001",
            "environment": "local",
        }
    )


def test_database_engine_creation() -> None:
    engine = create_database_engine("sqlite:///:memory:")

    assert str(engine.url) == "sqlite:///:memory:"
    assert engine.echo is False


def test_table_creation() -> None:
    engine = create_database_engine("sqlite:///:memory:")
    initialise_database(engine)

    table_names = set(inspect(engine).get_table_names())

    assert {"findings", "scan_runs"}.issubset(table_names)


def test_save_and_retrieve_all_findings() -> None:
    _engine, session_factory = create_in_memory_database()

    with session_factory() as session:
        save_findings(session, [_finding("STORE-001"), _finding("STORE-002")])
        records = get_all_findings(session)

    assert [record.finding_id for record in records] == ["STORE-001", "STORE-002"]


def test_get_finding_by_id() -> None:
    _engine, session_factory = create_in_memory_database()

    with session_factory() as session:
        save_findings(session, [_finding("STORE-001")])
        record = get_finding_by_id(session, "STORE-001")

    assert record is not None
    assert record.title == "Storage test finding"
    assert record.risk_score == 72


def test_delete_all_findings() -> None:
    _engine, session_factory = create_in_memory_database()

    with session_factory() as session:
        save_findings(session, [_finding("STORE-001")])
        delete_all_findings(session)
        records = get_all_findings(session)

    assert records == []


def test_evidence_json_serialisation() -> None:
    _engine, session_factory = create_in_memory_database()

    with session_factory() as session:
        save_findings(session, [_finding("STORE-001")])
        record = get_finding_by_id(session, "STORE-001")

    assert record is not None
    assert json.loads(record.evidence_json) == {"path": "evidence.json", "status": "partial"}


def test_session_factory_can_bind_to_created_engine() -> None:
    engine = create_database_engine("sqlite:///:memory:")
    initialise_database(engine)
    session_factory = create_session_factory(engine)

    with session_factory() as session:
        assert get_all_findings(session) == []
