"""Offline secret scanning adapters."""

from security_control_plane.product_security.adapters.base import BaseProductSecurityAdapter


class GitleaksAdapter(BaseProductSecurityAdapter):
    """Adapter for Gitleaks-style offline findings."""

    source_tool = "gitleaks"
    tool_category = "Secret Scanning"
    default_finding_type = "hardcoded_secret"
    default_security_domain = "Secret Management"

