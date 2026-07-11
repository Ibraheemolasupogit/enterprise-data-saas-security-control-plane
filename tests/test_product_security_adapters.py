"""Tests for offline Product Security source adapters."""

import json
from pathlib import Path

from security_control_plane.product_security.adapters.api_security_adapter import ApiSecurityAdapter
from security_control_plane.product_security.adapters.container_adapter import ContainerAdapter
from security_control_plane.product_security.adapters.dast_adapter import DastAdapter
from security_control_plane.product_security.adapters.iac_adapter import IacAdapter
from security_control_plane.product_security.adapters.sast_adapter import BanditAdapter, SemgrepAdapter
from security_control_plane.product_security.adapters.sca_adapter import PipAuditAdapter
from security_control_plane.product_security.adapters.secret_scan_adapter import GitleaksAdapter
from security_control_plane.product_security.models.finding import ProductSecurityFinding


ROOT = Path(__file__).resolve().parents[1]


def _fixture_record(filename: str) -> dict:
    payload = json.loads((ROOT / "data/input" / filename).read_text(encoding="utf-8"))
    return payload[0]


def test_semgrep_adapter_converts_sast_fixture() -> None:
    finding = SemgrepAdapter().normalise_record(_fixture_record("sast_findings.json"))

    assert isinstance(finding, ProductSecurityFinding)
    assert finding.source_tool == "semgrep"
    assert finding.tool_category == "SAST"
    assert finding.file == "services/profile/routes.py"
    assert finding.line == 42
    assert finding.cwe == "CWE-639"


def test_bandit_adapter_converts_bandit_style_record() -> None:
    finding = BanditAdapter().normalise_record(
        {
            "finding_id": "APPSEC-BANDIT-001",
            "issue_text": "Use of weak hash function",
            "issue_severity": "Medium",
            "issue_confidence": "High",
            "filename": "services/hash.py",
            "line_number": 12,
            "internet_exposure": False,
            "risk_score": 40,
            "priority": "P2",
            "application": "customer-identity-portal",
            "service": "profile-service",
            "repository": "customer-identity-portal",
            "branch": "main",
            "squad": "identity-platform",
            "technical_owner": "identity-tech-owner@example.invalid",
            "risk_owner": "identity-risk-owner@example.invalid",
            "remediation_owner": "identity-platform",
            "lifecycle_status": "detected",
            "verification_status": "not_started",
        }
    )

    assert finding.source_tool == "bandit"
    assert finding.tool_category == "SAST"
    assert finding.title == "Use of weak hash function"
    assert finding.file == "services/hash.py"
    assert finding.line == 12


def test_pip_audit_adapter_preserves_package_version_and_cve() -> None:
    finding = PipAuditAdapter().normalise_record(_fixture_record("sca_findings.json"))

    assert finding.source_tool == "pip-audit"
    assert finding.tool_category == "SCA"
    assert finding.package_name == "examplelib"
    assert finding.package_version == "1.2.3"
    assert finding.cve == "CVE-2026-0001"


def test_gitleaks_adapter_preserves_file_and_line() -> None:
    finding = GitleaksAdapter().normalise_record(_fixture_record("secret_scan_findings.json"))

    assert finding.source_tool == "gitleaks"
    assert finding.tool_category == "Secret Scanning"
    assert finding.file == "tests/fixtures/example.env"
    assert finding.line == 7


def test_checkov_adapter_preserves_resource_and_cloud_provider() -> None:
    finding = IacAdapter().normalise_record(_fixture_record("iac_findings.json"))

    assert finding.source_tool == "checkov"
    assert finding.tool_category == "IaC Scanning"
    assert finding.resource == "module.storage.synthetic_bucket"
    assert finding.cloud_provider == "aws"


def test_trivy_adapter_preserves_image_package_and_cve() -> None:
    finding = ContainerAdapter().normalise_record(_fixture_record("container_findings.json"))

    assert finding.source_tool == "trivy"
    assert finding.tool_category == "Container Scanning"
    assert finding.image == "registry.example.invalid/release-service:synthetic"
    assert finding.package_name == "synthetic-os-package"
    assert finding.cve == "CVE-2026-0002"


def test_zap_adapter_preserves_endpoint() -> None:
    finding = DastAdapter().normalise_record(_fixture_record("dast_findings.json"))

    assert finding.source_tool == "owasp-zap"
    assert finding.tool_category == "DAST"
    assert finding.endpoint == "https://app.example.invalid/profile"


def test_api_security_adapter_preserves_endpoint_and_owasp_category() -> None:
    finding = ApiSecurityAdapter().normalise_record(_fixture_record("api_security_findings.json"))

    assert finding.source_tool == "api-security-test"
    assert finding.tool_category == "API Security Testing"
    assert finding.endpoint == "https://api.example.invalid/query"
    assert finding.owasp_category == "API4:2023-Unrestricted Resource Consumption"


def test_adapter_applies_deterministic_source_reference_when_missing() -> None:
    raw_record = _fixture_record("api_security_findings.json")
    raw_record.pop("source_reference")

    finding = ApiSecurityAdapter().normalise_record(raw_record)

    assert finding.source_reference == "api-security-test://offline/APPSEC-API-001"

