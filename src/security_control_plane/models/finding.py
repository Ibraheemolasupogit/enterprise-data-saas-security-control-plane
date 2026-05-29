"""Unified finding model used by the offline normalisation pipeline."""

from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator


Severity = Literal["Critical", "High", "Medium", "Low", "Info"]
FindingStatus = Literal["Open", "In Progress", "Risk Accepted", "Remediated", "False Positive"]


class UnifiedFinding(BaseModel):
    """Common finding schema shared by SaaS, data-platform, and IAM sources."""

    model_config = ConfigDict(extra="allow")

    finding_id: str
    source: str
    source_repo: str
    source_system: str
    source_domain: str
    title: str
    severity: Severity
    status: FindingStatus = "Open"
    risk_score: int = Field(default=0, ge=0, le=100)

    source_finding_id: str | None = None
    category: str | None = None
    description: str | None = None
    control_id: str | None = None
    owner: str | None = None
    evidence_status: str | None = None
    raw_finding: dict[str, Any] = Field(default_factory=dict)

    @field_validator("finding_id", "source", "source_repo", "source_system", "source_domain", "title")
    @classmethod
    def required_text_must_not_be_blank(cls, value: str) -> str:
        if not value or not value.strip():
            raise ValueError("required text field must not be blank")
        return value

    @field_validator("severity", mode="before")
    @classmethod
    def normalise_severity(cls, value: Any) -> Any:
        if isinstance(value, str):
            mapping = {
                "critical": "Critical",
                "high": "High",
                "medium": "Medium",
                "low": "Low",
                "info": "Info",
                "informational": "Info",
            }
            return mapping.get(value.strip().lower(), value)
        return value

    @field_validator("status", mode="before")
    @classmethod
    def normalise_status(cls, value: Any) -> Any:
        if isinstance(value, str):
            mapping = {
                "open": "Open",
                "in_progress": "In Progress",
                "in progress": "In Progress",
                "risk_accepted": "Risk Accepted",
                "risk accepted": "Risk Accepted",
                "remediated": "Remediated",
                "false_positive": "False Positive",
                "false positive": "False Positive",
            }
            return mapping.get(value.strip().lower(), value)
        return value
