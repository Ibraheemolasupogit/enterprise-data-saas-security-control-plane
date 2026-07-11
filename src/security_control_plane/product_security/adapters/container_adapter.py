"""Offline container scanning adapters."""

from security_control_plane.product_security.adapters.base import BaseProductSecurityAdapter


class ContainerAdapter(BaseProductSecurityAdapter):
    """Adapter for Trivy-style offline findings."""

    source_tool = "trivy"
    tool_category = "Container Scanning"
    default_finding_type = "container_vulnerability"
    default_security_domain = "Container Security"

