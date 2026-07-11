"""Base adapter pattern for offline Product Security findings."""

from collections.abc import Mapping
from typing import Any

from security_control_plane.product_security.models.finding import ProductSecurityFinding


class UnsupportedProductSecuritySourceError(ValueError):
    """Raised when no offline adapter exists for a product-security source."""


class BaseProductSecurityAdapter:
    """Base adapter for deterministic offline product-security records."""

    source_tool: str
    tool_category: str
    default_finding_type = "product_security_finding"
    default_security_domain = "Product Security"

    field_aliases: Mapping[str, tuple[str, ...]] = {
        "finding_id": ("id", "check_id", "rule_id", "vulnerability_id", "threat_id"),
        "finding_type": ("type", "issue_type", "test_type", "vulnerability_type"),
        "security_domain": ("domain",),
        "title": ("name", "message", "issue_text", "alert", "threat_scenario"),
        "description": ("details", "long_description", "desc"),
        "scanner_severity": ("severity", "issue_severity"),
        "normalised_severity": ("severity", "issue_severity"),
        "confidence": ("issue_confidence",),
        "cve": ("vulnerability_id",),
        "cwe": ("cwe_id",),
        "package_name": ("dependency", "pkg_name", "library"),
        "package_version": ("installed_version", "version", "pkg_version"),
        "image": ("target", "image_name"),
        "resource": ("resource_id", "resource_name"),
        "endpoint": ("url", "api_endpoint"),
        "file": ("path", "filename", "file_path"),
        "line": ("line_number", "start_line"),
        "source_reference": ("fingerprint", "source_id", "reference"),
    }

    deterministic_defaults: Mapping[str, Any] = {
        "scanner_severity": "Info",
        "normalised_severity": "Info",
        "confidence": "Medium",
        "exploitability": "Unknown",
        "internet_exposure": False,
        "asset_criticality": "Medium",
        "data_sensitivity": "Internal",
        "privilege_required": "Unknown",
        "risk_score": 0,
        "priority": "P4",
        "environment": "test",
        "lifecycle_status": "detected",
        "verification_status": "not_started",
    }

    def normalise_records(self, raw_records: list[dict[str, Any]]) -> list[ProductSecurityFinding]:
        """Convert raw records into ProductSecurityFinding objects."""

        return [self.normalise_record(record) for record in raw_records]

    def normalise_record(self, raw_record: dict[str, Any]) -> ProductSecurityFinding:
        """Convert one raw record into a ProductSecurityFinding."""

        payload = dict(self.deterministic_defaults)
        payload.update(self._canonical_values(raw_record))
        payload.update(self._adapter_defaults(raw_record))
        payload["source_tool"] = self.source_tool
        payload["tool_category"] = self.tool_category
        payload["finding_type"] = payload.get("finding_type") or self.default_finding_type
        payload["security_domain"] = payload.get("security_domain") or self.default_security_domain
        payload["title"] = payload.get("title") or payload["finding_type"].replace("_", " ").title()
        payload["normalised_severity"] = payload.get("normalised_severity") or payload.get(
            "scanner_severity", "Info"
        )
        payload["source_reference"] = payload.get("source_reference") or self._source_reference(payload)
        return ProductSecurityFinding.model_validate(payload)

    def _adapter_defaults(self, raw_record: dict[str, Any]) -> dict[str, Any]:
        """Return adapter-specific defaults or mappings."""

        return {}

    def _canonical_values(self, raw_record: dict[str, Any]) -> dict[str, Any]:
        values = {
            field_name: raw_record[field_name]
            for field_name in ProductSecurityFinding.model_fields
            if raw_record.get(field_name) not in (None, "")
        }
        for canonical_field, aliases in self.field_aliases.items():
            if values.get(canonical_field) not in (None, ""):
                continue
            for alias in aliases:
                if raw_record.get(alias) not in (None, ""):
                    values[canonical_field] = raw_record[alias]
                    break
        return values

    def _source_reference(self, payload: dict[str, Any]) -> str:
        finding_id = payload.get("finding_id", "unknown")
        return f"{self.source_tool}://offline/{finding_id}"
