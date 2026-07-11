"""Canonical Product Security finding model for offline DevSecOps fixtures."""

from datetime import date
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field, StrictBool, field_validator


SourceTool = Literal[
    "semgrep",
    "bandit",
    "pip-audit",
    "gitleaks",
    "checkov",
    "trivy",
    "owasp-zap",
    "api-security-test",
    "threat-model",
    "secure-design-review",
]
ToolCategory = Literal[
    "SAST",
    "SCA",
    "Secret Scanning",
    "IaC Scanning",
    "Container Scanning",
    "DAST",
    "API Security Testing",
    "Threat Modelling",
    "Secure Design Review",
]
Severity = Literal["Critical", "High", "Medium", "Low", "Info"]
Priority = Literal["P0", "P1", "P2", "P3", "P4"]
LifecycleStatus = Literal[
    "detected",
    "validated",
    "triaged",
    "assigned",
    "in_remediation",
    "risk_accepted",
    "resolved",
    "verified",
    "closed",
]
VerificationStatus = Literal["not_started", "pending", "passed", "failed", "not_required"]


OWNERSHIP_FIELDS = ("remediation_owner", "technical_owner", "risk_owner", "squad", "application")


class ProductSecurityFinding(BaseModel):
    """Canonical product-security finding for synthetic scanner and design-review data."""

    model_config = ConfigDict(extra="forbid")

    finding_id: str
    source_tool: SourceTool
    tool_category: ToolCategory
    finding_type: str
    security_domain: str
    title: str
    description: str | None = None
    scanner_severity: Severity
    normalised_severity: Severity
    confidence: str | None = None
    exploitability: str | None = None
    internet_exposure: StrictBool
    asset_criticality: str | None = None
    data_sensitivity: str | None = None
    privilege_required: str | None = None
    existing_mitigations: str | None = None
    risk_score: int = Field(ge=0, le=100)
    priority: Priority
    application: str | None = None
    service: str | None = None
    repository: str | None = None
    branch: str | None = None
    component: str | None = None
    package_name: str | None = None
    package_version: str | None = None
    image: str | None = None
    resource: str | None = None
    endpoint: str | None = None
    file: str | None = None
    line: int | None = Field(default=None, gt=0)
    cve: str | None = None
    cwe: str | None = None
    owasp_category: str | None = None
    cloud_provider: str | None = None
    environment: str | None = None
    product: str | None = None
    squad: str | None = None
    security_champion: str | None = None
    technical_owner: str | None = None
    risk_owner: str | None = None
    remediation_owner: str | None = None
    lifecycle_status: LifecycleStatus
    first_detected: date | None = None
    last_detected: date | None = None
    due_date: date | None = None
    remediation_sla_days: int | None = Field(default=None, gt=0)
    remediation_guidance: str | None = None
    exception_id: str | None = None
    exception_expiry: date | None = None
    residual_risk: str | None = None
    verification_status: VerificationStatus
    closure_evidence: str | None = None
    source_reference: str | None = None

    @field_validator("finding_id", "finding_type", "security_domain", "title")
    @classmethod
    def required_text_must_not_be_blank(cls, value: str) -> str:
        """Reject empty text for required identifying fields."""

        if not value or not value.strip():
            raise ValueError("required text field must not be blank")
        return value

    def missing_ownership_fields(self) -> list[str]:
        """Return ownership fields missing from the finding."""

        return missing_ownership_fields(self)


def missing_ownership_fields(finding: ProductSecurityFinding) -> list[str]:
    """Surface missing ownership fields without blocking model creation."""

    missing = []
    for field_name in OWNERSHIP_FIELDS:
        value = getattr(finding, field_name)
        if value is None or str(value).strip() == "":
            missing.append(field_name)
    return missing

