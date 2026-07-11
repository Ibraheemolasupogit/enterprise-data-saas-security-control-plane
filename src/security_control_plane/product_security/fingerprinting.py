"""Deterministic fingerprinting and duplicate grouping for Product Security findings."""

from dataclasses import dataclass
from hashlib import sha256
from typing import Any

from security_control_plane.product_security.models.finding import ProductSecurityFinding


@dataclass(frozen=True)
class ProductSecurityDuplicateGroup:
    """Duplicate group for findings with the same deterministic fingerprint."""

    fingerprint: str
    primary_finding: ProductSecurityFinding
    findings: tuple[ProductSecurityFinding, ...]
    source_tools: tuple[str, ...]
    duplicate_count: int


def build_product_security_fingerprint(finding: ProductSecurityFinding) -> str:
    """Build a stable fingerprint from meaningful product-security fields."""

    parts = _fingerprint_parts(finding)
    canonical = "|".join(f"{key}={_normalise_value(value)}" for key, value in parts)
    return sha256(canonical.encode("utf-8")).hexdigest()[:24]


def attach_fingerprint(finding: ProductSecurityFinding) -> ProductSecurityFinding:
    """Return a copy of a finding with its deterministic fingerprint attached."""

    return finding.model_copy(
        update={"fingerprint": build_product_security_fingerprint(finding)},
    )


def group_duplicate_findings(
    findings: list[ProductSecurityFinding],
) -> list[ProductSecurityDuplicateGroup]:
    """Group findings by deterministic fingerprint without mutating inputs."""

    grouped: dict[str, list[ProductSecurityFinding]] = {}
    for finding in findings:
        fingerprint = build_product_security_fingerprint(finding)
        grouped.setdefault(fingerprint, []).append(finding)

    duplicate_groups: list[ProductSecurityDuplicateGroup] = []
    for fingerprint, group_findings in grouped.items():
        ordered_findings = tuple(
            sorted(group_findings, key=lambda item: (item.finding_id, item.source_tool))
        )
        duplicate_groups.append(
            ProductSecurityDuplicateGroup(
                fingerprint=fingerprint,
                primary_finding=ordered_findings[0],
                findings=ordered_findings,
                source_tools=tuple(sorted({finding.source_tool for finding in ordered_findings})),
                duplicate_count=len(ordered_findings),
            )
        )
    return sorted(
        duplicate_groups,
        key=lambda group: (group.primary_finding.finding_id, group.fingerprint),
    )


def _fingerprint_parts(finding: ProductSecurityFinding) -> tuple[tuple[str, Any], ...]:
    if finding.cve:
        return (
            ("kind", "cve"),
            ("cve", finding.cve),
            ("package_name", finding.package_name),
            ("package_version", finding.package_version),
            ("application", finding.application),
            ("service", finding.service),
            ("environment", finding.environment),
        )

    if finding.cwe and finding.file:
        return (
            ("kind", "code"),
            ("finding_type", finding.finding_type),
            ("cwe", finding.cwe),
            ("repository", finding.repository),
            ("file", finding.file),
            ("line", finding.line),
            ("application", finding.application),
            ("service", finding.service),
            ("environment", finding.environment),
        )

    if finding.endpoint:
        return (
            ("kind", "endpoint"),
            ("finding_type", finding.finding_type),
            ("owasp_category", finding.owasp_category),
            ("endpoint", finding.endpoint),
            ("application", finding.application),
            ("service", finding.service),
            ("environment", finding.environment),
        )

    if finding.resource:
        return (
            ("kind", "resource"),
            ("finding_type", finding.finding_type),
            ("resource", finding.resource),
            ("cloud_provider", finding.cloud_provider),
            ("application", finding.application),
            ("service", finding.service),
            ("environment", finding.environment),
        )

    return (
        ("kind", "generic"),
        ("finding_type", finding.finding_type),
        ("component", finding.component),
        ("repository", finding.repository),
        ("application", finding.application),
        ("service", finding.service),
        ("environment", finding.environment),
    )


def _normalise_value(value: Any) -> str:
    if value is None:
        return "<missing>"
    return " ".join(str(value).strip().lower().split()) or "<missing>"

