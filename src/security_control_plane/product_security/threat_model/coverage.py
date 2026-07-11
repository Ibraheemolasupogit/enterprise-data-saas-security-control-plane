"""Coverage analysis for threat-model and secure design review risks."""

from security_control_plane.product_security.models.threat_model import ThreatModelRisk


def find_risks_without_required_controls(
    risks: list[ThreatModelRisk],
) -> list[ThreatModelRisk]:
    """Return risks without required controls."""

    return [risk for risk in risks if not _has_value(risk.required_controls)]


def find_risks_without_owners(risks: list[ThreatModelRisk]) -> list[ThreatModelRisk]:
    """Return risks without owners."""

    return [risk for risk in risks if not _has_value(risk.owner)]


def calculate_threat_model_control_coverage(
    risks: list[ThreatModelRisk],
) -> dict[str, float | int]:
    """Calculate deterministic threat-model control and owner coverage metrics."""

    total = len(risks)
    with_required_controls = total - len(find_risks_without_required_controls(risks))
    with_owners = total - len(find_risks_without_owners(risks))
    open_residual_risk = sum(
        1
        for risk in risks
        if _has_value(risk.residual_risk) and risk.status not in {"accepted", "closed"}
    )

    return {
        "total_risks": total,
        "risks_with_required_controls": with_required_controls,
        "risks_with_owners": with_owners,
        "risks_with_open_residual_risk": open_residual_risk,
        "required_controls_coverage_percent": _percentage(with_required_controls, total),
        "owner_coverage_percent": _percentage(with_owners, total),
    }


def calculate_threat_model_status_summary(
    risks: list[ThreatModelRisk],
) -> dict[str, dict[str, int]]:
    """Return count summaries by status and threat category."""

    return {
        "by_status": _count_by(risks, "status"),
        "by_threat_category": _count_by(risks, "threat_category"),
    }


def _count_by(risks: list[ThreatModelRisk], field_name: str) -> dict[str, int]:
    counts: dict[str, int] = {}
    for risk in risks:
        value = str(getattr(risk, field_name) or "Unassigned")
        counts[value] = counts.get(value, 0) + 1
    return dict(sorted(counts.items()))


def _percentage(numerator: int, denominator: int) -> float:
    if denominator == 0:
        return 0.0
    return round((numerator / denominator) * 100, 2)


def _has_value(value: str | None) -> bool:
    return value is not None and value.strip() != ""

