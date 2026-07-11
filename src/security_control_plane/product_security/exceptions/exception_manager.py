"""Time-bound exception management for Product Security findings."""

from datetime import date

from security_control_plane.product_security.models.exception import ProductSecurityException
from security_control_plane.product_security.models.finding import ProductSecurityFinding


class InvalidProductSecurityExceptionError(ValueError):
    """Raised when an exception cannot support risk acceptance."""


def is_exception_expired(
    exception_record: ProductSecurityException,
    as_of: date | None = None,
) -> bool:
    """Return whether an exception is expired at the supplied date."""

    current_date = as_of or date.today()
    return exception_record.status == "expired" or exception_record.expiry_date < current_date


def is_exception_active(
    exception_record: ProductSecurityException,
    as_of: date | None = None,
) -> bool:
    """Return whether an exception is approved and not expired."""

    return exception_record.status == "approved" and not is_exception_expired(
        exception_record,
        as_of=as_of,
    )


def validate_exception_for_risk_acceptance(
    exception_record: ProductSecurityException,
    as_of: date | None = None,
) -> None:
    """Validate that an exception can support risk acceptance."""

    missing_fields = []
    required_fields = (
        "exception_id",
        "approver",
        "business_justification",
        "technical_mitigation",
        "expiry_date",
        "residual_risk",
        "risk_owner",
    )
    for field_name in required_fields:
        value = getattr(exception_record, field_name)
        if value is None or str(value).strip() == "":
            missing_fields.append(field_name)

    if missing_fields:
        raise InvalidProductSecurityExceptionError(
            "risk acceptance exception missing required fields: "
            + ", ".join(sorted(missing_fields))
        )

    if not is_exception_active(exception_record, as_of=as_of):
        raise InvalidProductSecurityExceptionError(
            "only approved, non-expired exceptions can support risk acceptance"
        )


def apply_exception_to_finding(
    finding: ProductSecurityFinding,
    exception_record: ProductSecurityException,
    as_of: date | None = None,
) -> ProductSecurityFinding:
    """Return a copy of a finding with a valid risk-acceptance exception applied."""

    validate_exception_for_risk_acceptance(exception_record, as_of=as_of)
    return finding.model_copy(
        update={
            "lifecycle_status": "risk_accepted",
            "exception_id": exception_record.exception_id,
            "exception_expiry": exception_record.expiry_date,
            "residual_risk": exception_record.residual_risk,
        }
    )


def list_expired_exceptions(
    exception_records: list[ProductSecurityException],
    as_of: date | None = None,
) -> list[ProductSecurityException]:
    """Return all expired exceptions at the supplied date."""

    return [
        exception_record
        for exception_record in exception_records
        if is_exception_expired(exception_record, as_of=as_of)
    ]

