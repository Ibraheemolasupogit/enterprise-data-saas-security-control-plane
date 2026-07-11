"""Normalise offline Product Security records into ProductSecurityFinding objects."""

from pathlib import Path
from typing import Any

from security_control_plane.product_security.models.finding import ProductSecurityFinding
from security_control_plane.product_security.normalization.source_router import (
    adapter_for_source_tool,
    load_json_records,
)


def normalise_product_security_findings(
    raw_records: list[dict[str, Any]],
    source_tool: str,
) -> list[ProductSecurityFinding]:
    """Normalise raw records from one source tool."""

    adapter = adapter_for_source_tool(source_tool)
    return adapter.normalise_records(raw_records)


def normalise_product_security_sources(
    source_paths: dict[str, str | Path],
) -> list[ProductSecurityFinding]:
    """Normalise product-security records from explicit source-tool paths."""

    findings: list[ProductSecurityFinding] = []
    for source_tool, source_path in source_paths.items():
        findings.extend(
            normalise_product_security_findings(load_json_records(source_path), source_tool)
        )
    return findings

