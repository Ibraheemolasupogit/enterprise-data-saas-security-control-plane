"""Route configured offline Product Security sources to adapters."""

import json
from pathlib import Path
from typing import Any

from security_control_plane.product_security.adapters.api_security_adapter import ApiSecurityAdapter
from security_control_plane.product_security.adapters.base import (
    BaseProductSecurityAdapter,
    UnsupportedProductSecuritySourceError,
)
from security_control_plane.product_security.adapters.container_adapter import ContainerAdapter
from security_control_plane.product_security.adapters.dast_adapter import DastAdapter
from security_control_plane.product_security.adapters.iac_adapter import IacAdapter
from security_control_plane.product_security.adapters.sast_adapter import BanditAdapter, SemgrepAdapter
from security_control_plane.product_security.adapters.sca_adapter import PipAuditAdapter
from security_control_plane.product_security.adapters.secret_scan_adapter import GitleaksAdapter
from security_control_plane.product_security.config import get_product_security_sources
from security_control_plane.product_security.models.finding import ProductSecurityFinding


ADAPTERS: dict[str, type[BaseProductSecurityAdapter]] = {
    "semgrep": SemgrepAdapter,
    "bandit": BanditAdapter,
    "pip-audit": PipAuditAdapter,
    "gitleaks": GitleaksAdapter,
    "checkov": IacAdapter,
    "trivy": ContainerAdapter,
    "owasp-zap": DastAdapter,
    "api-security-test": ApiSecurityAdapter,
    "secure-design-review": BaseProductSecurityAdapter,
    "threat-model": BaseProductSecurityAdapter,
}

ADAPTER_OVERRIDES: dict[str, dict[str, str]] = {
    "secure-design-review": {
        "tool_category": "Secure Design Review",
        "finding_type": "secure_design_review_finding",
        "security_domain": "Secure Design",
    },
    "threat-model": {
        "tool_category": "Threat Modelling",
        "finding_type": "threat_model_risk",
        "security_domain": "Threat Modelling",
    },
}


def adapter_for_source_tool(source_tool: str) -> BaseProductSecurityAdapter:
    """Return the adapter for a source tool."""

    adapter_class = ADAPTERS.get(source_tool)
    if adapter_class is None:
        raise UnsupportedProductSecuritySourceError(
            f"Unsupported product-security source_tool: {source_tool}"
        )

    adapter = adapter_class()
    if source_tool in ADAPTER_OVERRIDES:
        override = ADAPTER_OVERRIDES[source_tool]
        adapter.source_tool = source_tool
        adapter.tool_category = override["tool_category"]
        adapter.default_finding_type = override["finding_type"]
        adapter.default_security_domain = override["security_domain"]
    return adapter


def load_product_security_sources(
    config_path: str | Path = "config/product_security.yaml",
) -> list[ProductSecurityFinding]:
    """Load all configured offline product-security sources."""

    config_file = Path(config_path)
    repo_root = config_file.parent.parent
    findings: list[ProductSecurityFinding] = []

    for source in get_product_security_sources(config_file):
        if not isinstance(source, dict):
            raise ValueError("Each product-security source must be an object")

        source_tool = str(source.get("source_tool", ""))
        input_path = source.get("input_path")
        if not source_tool or not input_path:
            raise ValueError("Each product-security source requires source_tool and input_path")

        resolved_path = Path(input_path)
        if not resolved_path.is_absolute():
            resolved_path = repo_root / resolved_path

        adapter = adapter_for_source_tool(source_tool)
        findings.extend(adapter.normalise_records(load_json_records(resolved_path)))

    return findings


def load_json_records(path: str | Path) -> list[dict[str, Any]]:
    """Load raw JSON records from a local file."""

    input_path = Path(path)
    if input_path.stat().st_size == 0:
        return []

    payload = json.loads(input_path.read_text(encoding="utf-8"))
    if payload in (None, ""):
        return []
    if not isinstance(payload, list):
        raise ValueError(f"Expected JSON array in {input_path}")
    for index, item in enumerate(payload):
        if not isinstance(item, dict):
            raise ValueError(f"Expected object at index {index} in {input_path}")
    return payload

