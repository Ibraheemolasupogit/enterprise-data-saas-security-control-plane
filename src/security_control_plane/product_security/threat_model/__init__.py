"""Threat-model and secure design review integration helpers."""

from security_control_plane.product_security.threat_model.coverage import (
    calculate_threat_model_control_coverage,
    calculate_threat_model_status_summary,
    find_risks_without_owners,
    find_risks_without_required_controls,
)
from security_control_plane.product_security.threat_model.ingestion import (
    load_secure_design_review_risks,
    load_threat_model_risks,
)
from security_control_plane.product_security.threat_model.mapper import (
    map_threat_model_risk_to_product_security_finding,
    map_threat_model_risks_to_findings,
)

__all__ = [
    "calculate_threat_model_control_coverage",
    "calculate_threat_model_status_summary",
    "find_risks_without_owners",
    "find_risks_without_required_controls",
    "load_secure_design_review_risks",
    "load_threat_model_risks",
    "map_threat_model_risk_to_product_security_finding",
    "map_threat_model_risks_to_findings",
]

