"""Product Security SLA assignment."""

from datetime import date, timedelta
from pathlib import Path

from security_control_plane.product_security.models.finding import ProductSecurityFinding
from security_control_plane.utils.config_loader import load_yaml_config


DEFAULT_PRODUCT_SECURITY_SLA_CONFIG = Path("config/product_security_sla.yaml")


def get_product_security_sla_days(
    priority: str,
    severity: str,
    config_path: str | Path = DEFAULT_PRODUCT_SECURITY_SLA_CONFIG,
) -> int:
    """Return SLA days for a priority/severity pair."""

    config = load_yaml_config(config_path)
    sla_days = config.get("sla_days", {})
    severity_config = sla_days.get(severity, {})
    if priority in severity_config:
        return int(severity_config[priority])

    fallback_by_priority = {"P0": 3, "P1": 14, "P2": 45, "P3": 90, "P4": 180}
    return fallback_by_priority[priority]


def assign_product_security_due_date(
    finding: ProductSecurityFinding,
    base_date: date | None = None,
    config_path: str | Path = DEFAULT_PRODUCT_SECURITY_SLA_CONFIG,
) -> date:
    """Calculate a deterministic due date for a Product Security finding."""

    start_date = base_date or finding.first_detected or date.today()
    sla_days = get_product_security_sla_days(
        finding.priority,
        finding.normalised_severity,
        config_path=config_path,
    )
    return start_date + timedelta(days=sla_days)


def apply_product_security_sla(
    findings: list[ProductSecurityFinding],
    base_date: date | None = None,
    config_path: str | Path = DEFAULT_PRODUCT_SECURITY_SLA_CONFIG,
) -> list[ProductSecurityFinding]:
    """Return copies of findings with remediation SLA days and due date assigned."""

    updated_findings = []
    for finding in findings:
        sla_days = get_product_security_sla_days(
            finding.priority,
            finding.normalised_severity,
            config_path=config_path,
        )
        due_date = assign_product_security_due_date(
            finding,
            base_date=base_date,
            config_path=config_path,
        )
        updated_findings.append(
            finding.model_copy(
                update={
                    "remediation_sla_days": sla_days,
                    "due_date": due_date,
                }
            )
        )
    return updated_findings
