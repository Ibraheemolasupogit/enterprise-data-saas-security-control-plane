"""Offline SAST adapters."""

from typing import Any

from security_control_plane.product_security.adapters.base import BaseProductSecurityAdapter


class SemgrepAdapter(BaseProductSecurityAdapter):
    """Adapter for Semgrep-style offline findings."""

    source_tool = "semgrep"
    tool_category = "SAST"
    default_finding_type = "static_analysis_finding"
    default_security_domain = "Application Security"

    def _adapter_defaults(self, raw_record: dict[str, Any]) -> dict[str, Any]:
        return {
            "cwe": raw_record.get("cwe") or raw_record.get("metadata", {}).get("cwe"),
            "owasp_category": raw_record.get("owasp_category")
            or raw_record.get("metadata", {}).get("owasp"),
        }


class BanditAdapter(BaseProductSecurityAdapter):
    """Adapter for Bandit-style offline findings."""

    source_tool = "bandit"
    tool_category = "SAST"
    default_finding_type = "python_static_analysis_finding"
    default_security_domain = "Application Security"

