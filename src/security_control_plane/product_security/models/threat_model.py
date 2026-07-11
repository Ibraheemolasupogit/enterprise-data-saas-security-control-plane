"""Threat-model risk model for offline Product Security foundations."""

from typing import Literal

from pydantic import BaseModel, ConfigDict, field_validator


ThreatStatus = Literal["open", "triaged", "accepted", "mitigated", "verified", "closed"]
Likelihood = Literal["Low", "Medium", "High"]
Impact = Literal["Low", "Medium", "High"]


class ThreatModelRisk(BaseModel):
    """Threat model or secure design risk that can later enter remediation tracking."""

    model_config = ConfigDict(extra="forbid")

    threat_id: str
    asset: str
    data_flow: str | None = None
    trust_boundary: str | None = None
    threat_category: str
    threat_scenario: str
    affected_component: str | None = None
    likelihood: Likelihood
    impact: Impact
    existing_controls: str | None = None
    required_controls: str
    residual_risk: str | None = None
    owner: str
    squad: str
    application: str
    service: str
    status: ThreatStatus

    @field_validator(
        "threat_id",
        "asset",
        "threat_category",
        "threat_scenario",
        "required_controls",
        "owner",
        "squad",
        "application",
        "service",
    )
    @classmethod
    def required_text_must_not_be_blank(cls, value: str) -> str:
        """Reject empty text for required threat model fields."""

        if not value or not value.strip():
            raise ValueError("required text field must not be blank")
        return value

