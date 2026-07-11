"""Tests for Product Security normalisation and routing."""

import json
from pathlib import Path

import pytest

from security_control_plane.product_security.config import (
    get_product_security_sources,
    load_product_security_config,
)
from security_control_plane.product_security.models.finding import ProductSecurityFinding
from security_control_plane.product_security.normalization.normalizer import (
    normalise_product_security_findings,
    normalise_product_security_sources,
)
from security_control_plane.product_security.normalization.source_router import (
    adapter_for_source_tool,
    load_json_records,
    load_product_security_sources,
)
from security_control_plane.product_security.adapters.base import (
    UnsupportedProductSecuritySourceError,
)


ROOT = Path(__file__).resolve().parents[1]


def test_product_security_config_loader_returns_sources() -> None:
    config = load_product_security_config(ROOT / "config/product_security.yaml")
    sources = get_product_security_sources(ROOT / "config/product_security.yaml")

    assert config["product_security"]["mode"] == "offline"
    assert len(sources) == 9


def test_router_loads_all_configured_product_security_sources() -> None:
    findings = load_product_security_sources(ROOT / "config/product_security.yaml")

    assert len(findings) == 9
    assert all(isinstance(finding, ProductSecurityFinding) for finding in findings)
    assert {finding.source_tool for finding in findings} == {
        "semgrep",
        "pip-audit",
        "gitleaks",
        "checkov",
        "trivy",
        "owasp-zap",
        "api-security-test",
        "threat-model",
        "secure-design-review",
    }


def test_router_normalises_threat_model_source_into_product_security_finding() -> None:
    findings = load_product_security_sources(ROOT / "config/product_security.yaml")
    threat_finding = next(finding for finding in findings if finding.source_tool == "threat-model")

    assert threat_finding.finding_id == "TM-001"
    assert threat_finding.tool_category == "Threat Modelling"
    assert threat_finding.title.startswith("Attacker attempts")
    assert threat_finding.application == "customer-identity-portal"
    assert threat_finding.service == "profile-service"


def test_unsupported_source_tool_raises_clear_error() -> None:
    with pytest.raises(UnsupportedProductSecuritySourceError, match="unsupported-scanner"):
        adapter_for_source_tool("unsupported-scanner")


def test_empty_input_file_returns_empty_list(tmp_path) -> None:
    empty_file = tmp_path / "empty.json"
    empty_file.write_text("", encoding="utf-8")

    assert load_json_records(empty_file) == []


def test_empty_configured_source_is_handled_gracefully(tmp_path) -> None:
    empty_file = tmp_path / "empty_findings.json"
    empty_file.write_text("[]", encoding="utf-8")
    config_file = tmp_path / "product_security.yaml"
    config_file.write_text(
        "\n".join(
            [
                "product_security:",
                "  enabled: false",
                "  mode: offline",
                "offline_sources:",
                "  - source_tool: semgrep",
                "    tool_category: SAST",
                f"    input_path: {empty_file}",
            ]
        ),
        encoding="utf-8",
    )

    assert load_product_security_sources(config_file) == []


def test_normalise_product_security_findings_helper() -> None:
    raw_records = json.loads((ROOT / "data/input/sast_findings.json").read_text(encoding="utf-8"))

    findings = normalise_product_security_findings(raw_records, "semgrep")

    assert len(findings) == 1
    assert findings[0].source_tool == "semgrep"


def test_normalise_product_security_sources_helper() -> None:
    findings = normalise_product_security_sources(
        {
            "semgrep": ROOT / "data/input/sast_findings.json",
            "pip-audit": ROOT / "data/input/sca_findings.json",
        }
    )

    assert [finding.finding_id for finding in findings] == ["APPSEC-SAST-001", "APPSEC-SCA-001"]

