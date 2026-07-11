"""Offline API security testing adapters."""

from security_control_plane.product_security.adapters.base import BaseProductSecurityAdapter


class ApiSecurityAdapter(BaseProductSecurityAdapter):
    """Adapter for offline API security testing findings."""

    source_tool = "api-security-test"
    tool_category = "API Security Testing"
    default_finding_type = "api_security_finding"
    default_security_domain = "API Security"

