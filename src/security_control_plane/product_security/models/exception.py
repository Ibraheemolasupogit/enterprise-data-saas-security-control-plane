"""Product Security exception model."""

from datetime import date
from typing import Literal

from pydantic import BaseModel, ConfigDict, field_validator


ExceptionStatus = Literal["requested", "approved", "rejected", "expired", "revoked"]


class ProductSecurityException(BaseModel):
    """Risk exception record for a product-security finding."""

    model_config = ConfigDict(extra="forbid")

    exception_id: str
    finding_id: str
    business_justification: str
    technical_mitigation: str
    risk_owner: str
    approver: str | None = None
    approval_date: date | None = None
    expiry_date: date
    review_date: date | None = None
    residual_risk: str
    status: ExceptionStatus

    @field_validator(
        "exception_id",
        "finding_id",
        "business_justification",
        "technical_mitigation",
        "risk_owner",
        "residual_risk",
    )
    @classmethod
    def required_text_must_not_be_blank(cls, value: str) -> str:
        """Reject empty text for required exception fields."""

        if not value or not value.strip():
            raise ValueError("required text field must not be blank")
        return value

