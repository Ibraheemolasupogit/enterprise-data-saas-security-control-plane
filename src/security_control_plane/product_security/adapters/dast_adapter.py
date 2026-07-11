"""Offline DAST adapters."""

from security_control_plane.product_security.adapters.base import BaseProductSecurityAdapter


class DastAdapter(BaseProductSecurityAdapter):
    """Adapter for OWASP ZAP-style offline findings."""

    source_tool = "owasp-zap"
    tool_category = "DAST"
    default_finding_type = "dynamic_application_security_finding"
    default_security_domain = "Application Security"

