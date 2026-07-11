"""Offline infrastructure-as-code scanning adapters."""

from security_control_plane.product_security.adapters.base import BaseProductSecurityAdapter


class IacAdapter(BaseProductSecurityAdapter):
    """Adapter for Checkov-style offline findings."""

    source_tool = "checkov"
    tool_category = "IaC Scanning"
    default_finding_type = "iac_policy_violation"
    default_security_domain = "Cloud Security"

