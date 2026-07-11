"""Offline software composition analysis adapters."""

from typing import Any

from security_control_plane.product_security.adapters.base import BaseProductSecurityAdapter


class PipAuditAdapter(BaseProductSecurityAdapter):
    """Adapter for pip-audit-style offline findings."""

    source_tool = "pip-audit"
    tool_category = "SCA"
    default_finding_type = "vulnerable_dependency"
    default_security_domain = "Software Supply Chain Security"

    def _adapter_defaults(self, raw_record: dict[str, Any]) -> dict[str, Any]:
        aliases = raw_record.get("aliases") or []
        cve = raw_record.get("cve") or raw_record.get("vulnerability_id")
        if not cve and aliases:
            cve = aliases[0]
        return {
            "package_name": raw_record.get("package_name") or raw_record.get("name"),
            "package_version": raw_record.get("package_version") or raw_record.get("version"),
            "cve": cve,
        }

