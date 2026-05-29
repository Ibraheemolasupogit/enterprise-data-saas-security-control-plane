"""SQLAlchemy schema for local security control plane storage."""

from datetime import UTC, datetime

from sqlalchemy import DateTime, Integer, String, Text
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column


class Base(DeclarativeBase):
    """Base class for storage models."""


def utc_now() -> datetime:
    """Return a timezone-aware UTC timestamp."""

    return datetime.now(UTC)


class FindingRecord(Base):
    """Persisted enriched unified finding."""

    __tablename__ = "findings"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    finding_id: Mapped[str] = mapped_column(String(255), unique=True, nullable=False, index=True)
    source_system: Mapped[str] = mapped_column(String(255), nullable=False)
    source_repo: Mapped[str] = mapped_column(String(255), nullable=False, index=True)
    source_domain: Mapped[str] = mapped_column(String(255), nullable=False, index=True)
    title: Mapped[str] = mapped_column(String(500), nullable=False)
    description: Mapped[str | None] = mapped_column(Text)
    resource_type: Mapped[str | None] = mapped_column(String(255))
    resource_name: Mapped[str | None] = mapped_column(String(255))
    resource_id: Mapped[str | None] = mapped_column(String(255))
    category: Mapped[str | None] = mapped_column(String(255), index=True)
    severity: Mapped[str] = mapped_column(String(50), nullable=False, index=True)
    risk_score: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    cis_control: Mapped[str | None] = mapped_column(String(255))
    nist_category: Mapped[str | None] = mapped_column(String(255))
    iso_domain: Mapped[str | None] = mapped_column(String(255))
    evidence_json: Mapped[str | None] = mapped_column(Text)
    recommendation: Mapped[str | None] = mapped_column(Text)
    remediation_owner: Mapped[str | None] = mapped_column(String(255), index=True)
    status: Mapped[str] = mapped_column(String(100), nullable=False, index=True)
    due_date: Mapped[str | None] = mapped_column(String(50))
    sla_status: Mapped[str | None] = mapped_column(String(100), index=True)
    evidence_completeness_score: Mapped[int | None] = mapped_column(Integer)
    scan_id: Mapped[str | None] = mapped_column(String(255), index=True)
    environment: Mapped[str | None] = mapped_column(String(100), index=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utc_now, nullable=False)
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        default=utc_now,
        onupdate=utc_now,
        nullable=False,
    )


class ScanRunRecord(Base):
    """Persisted scan run metadata."""

    __tablename__ = "scan_runs"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    scan_id: Mapped[str] = mapped_column(String(255), unique=True, nullable=False, index=True)
    source_repo: Mapped[str | None] = mapped_column(String(255))
    source_system: Mapped[str | None] = mapped_column(String(255))
    source_domain: Mapped[str | None] = mapped_column(String(255))
    environment: Mapped[str | None] = mapped_column(String(100))
    started_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    completed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    status: Mapped[str | None] = mapped_column(String(100))
    finding_count: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
