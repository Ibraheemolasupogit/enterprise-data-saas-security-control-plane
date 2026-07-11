"""Tests for deterministic Product Security fingerprinting and deduplication."""

from security_control_plane.product_security.fingerprinting import (
    attach_fingerprint,
    build_product_security_fingerprint,
    group_duplicate_findings,
)
from security_control_plane.product_security.models.finding import ProductSecurityFinding


def _finding(**overrides: object) -> ProductSecurityFinding:
    payload = {
        "finding_id": "APPSEC-DEDUP-001",
        "source_tool": "pip-audit",
        "tool_category": "SCA",
        "finding_type": "vulnerable_dependency",
        "security_domain": "Software Supply Chain Security",
        "title": "Duplicate package vulnerability",
        "scanner_severity": "High",
        "normalised_severity": "High",
        "internet_exposure": False,
        "risk_score": 75,
        "priority": "P1",
        "application": "data-access-api",
        "service": "query-service",
        "repository": "data-access-api",
        "branch": "main",
        "component": "dependency",
        "package_name": "examplelib",
        "package_version": "1.2.3",
        "cve": "CVE-2026-0001",
        "environment": "test",
        "squad": "data-access",
        "technical_owner": "data-tech-owner@example.invalid",
        "risk_owner": "data-risk-owner@example.invalid",
        "remediation_owner": "data-access",
        "lifecycle_status": "detected",
        "verification_status": "not_started",
    }
    payload.update(overrides)
    return ProductSecurityFinding.model_validate(payload)


def test_same_vulnerability_from_two_tools_receives_same_fingerprint() -> None:
    sca_finding = _finding(finding_id="APPSEC-SCA-001", source_tool="pip-audit", tool_category="SCA")
    container_finding = _finding(
        finding_id="APPSEC-CONTAINER-001",
        source_tool="trivy",
        tool_category="Container Scanning",
        image="registry.example.invalid/query-service:synthetic",
    )

    assert build_product_security_fingerprint(sca_finding) == build_product_security_fingerprint(
        container_finding
    )


def test_different_files_or_endpoints_produce_different_fingerprints() -> None:
    first = _finding(
        finding_id="APPSEC-CODE-001",
        source_tool="semgrep",
        tool_category="SAST",
        finding_type="broken_access_control",
        cve=None,
        cwe="CWE-639",
        file="services/profile/routes.py",
        line=42,
    )
    second = _finding(
        finding_id="APPSEC-CODE-002",
        source_tool="semgrep",
        tool_category="SAST",
        finding_type="broken_access_control",
        cve=None,
        cwe="CWE-639",
        file="services/profile/admin_routes.py",
        line=42,
    )

    assert build_product_security_fingerprint(first) != build_product_security_fingerprint(second)


def test_duplicate_groups_preserve_source_tools_and_count() -> None:
    findings = [
        _finding(finding_id="APPSEC-SCA-001", source_tool="pip-audit", tool_category="SCA"),
        _finding(
            finding_id="APPSEC-CONTAINER-001",
            source_tool="trivy",
            tool_category="Container Scanning",
        ),
    ]

    groups = group_duplicate_findings(findings)

    assert len(groups) == 1
    assert groups[0].duplicate_count == 2
    assert groups[0].source_tools == ("pip-audit", "trivy")


def test_duplicate_group_primary_finding_is_deterministic() -> None:
    findings = [
        _finding(finding_id="APPSEC-Z-001", source_tool="trivy", tool_category="Container Scanning"),
        _finding(finding_id="APPSEC-A-001", source_tool="pip-audit", tool_category="SCA"),
    ]

    group = group_duplicate_findings(findings)[0]

    assert group.primary_finding.finding_id == "APPSEC-A-001"


def test_fingerprinting_is_stable_across_repeated_calls() -> None:
    finding = _finding()

    assert build_product_security_fingerprint(finding) == build_product_security_fingerprint(finding)


def test_missing_optional_fields_do_not_break_fingerprinting() -> None:
    finding = _finding(
        cve=None,
        cwe=None,
        package_name=None,
        package_version=None,
        endpoint=None,
        resource=None,
        file=None,
        line=None,
    )

    fingerprint = build_product_security_fingerprint(finding)

    assert isinstance(fingerprint, str)
    assert len(fingerprint) == 24


def test_attach_fingerprint_returns_copy_without_mutating_original() -> None:
    finding = _finding()

    enriched = attach_fingerprint(finding)

    assert getattr(finding, "fingerprint", None) is None
    assert enriched.fingerprint == build_product_security_fingerprint(finding)

