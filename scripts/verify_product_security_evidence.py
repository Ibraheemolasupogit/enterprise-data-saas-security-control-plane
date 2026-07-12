"""Verify Product Security generated artifacts and evidence manifest."""

from __future__ import annotations

import json
import sys
from pathlib import Path
from typing import Any


EXPECTED_PRODUCT_SECURITY_OUTPUTS = [
    "normalised-product-security-findings.json",
    "normalised-product-security-findings.csv",
    "product-security-risk-register.json",
    "product-security-remediation-register.csv",
    "security-exceptions.json",
    "threat-model-risk-register.json",
    "squad-security-scorecard.csv",
    "overdue-findings.csv",
    "product-security-control-coverage.json",
    "product-security-evidence-manifest.json",
]


def calculate_sha256(path: str | Path) -> str:
    """Calculate a SHA-256 checksum for a local artifact."""

    import hashlib

    digest = hashlib.sha256()
    with Path(path).open("rb") as file:
        for chunk in iter(lambda: file.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def verify_product_security_evidence(
    output_dir: str | Path = "outputs/product_security",
    repo_root: str | Path = ".",
) -> list[str]:
    """Return verification errors for Product Security artifacts."""

    root = Path(repo_root).resolve()
    output_path = Path(output_dir)
    if not output_path.is_absolute():
        output_path = root / output_path

    errors: list[str] = []
    for filename in EXPECTED_PRODUCT_SECURITY_OUTPUTS:
        artifact_path = output_path / filename
        if not artifact_path.exists():
            errors.append(f"Missing expected Product Security artifact: {artifact_path}")

    manifest_path = output_path / "product-security-evidence-manifest.json"
    if not manifest_path.exists():
        return errors

    try:
        manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    except json.JSONDecodeError as exc:
        return [*errors, f"Evidence manifest is not valid JSON: {exc}"]

    artifacts = manifest.get("artifacts")
    if not isinstance(artifacts, list) or not artifacts:
        errors.append("Evidence manifest must contain a non-empty artifacts list")
        return errors

    for artifact in artifacts:
        errors.extend(_verify_manifest_artifact(artifact, root))

    return errors


def main() -> int:
    """Run Product Security evidence verification and return an exit code."""

    errors = verify_product_security_evidence()
    if errors:
        print("Product Security evidence verification failed:")
        for error in errors:
            print(f"- {error}")
        return 1

    print("Product Security evidence verification passed.")
    return 0


def _verify_manifest_artifact(artifact: Any, repo_root: Path) -> list[str]:
    errors: list[str] = []
    if not isinstance(artifact, dict):
        return ["Evidence manifest artifact entries must be objects"]

    artifact_path_value = artifact.get("artifact_path")
    checksum = artifact.get("checksum")
    artifact_type = artifact.get("artifact_type") or "unknown"

    if not artifact_path_value:
        errors.append(f"Manifest artifact {artifact_type} is missing artifact_path")
        return errors

    artifact_path = Path(str(artifact_path_value))
    if not artifact_path.is_absolute():
        artifact_path = repo_root / artifact_path

    if not artifact_path.exists():
        errors.append(f"Manifest artifact does not exist: {artifact_path}")
        return errors

    if not checksum:
        errors.append(f"Manifest artifact {artifact_path_value} is missing checksum")
        return errors

    actual_checksum = calculate_sha256(artifact_path)
    if actual_checksum != checksum:
        errors.append(
            f"Checksum mismatch for {artifact_path_value}: "
            f"manifest={checksum} actual={actual_checksum}"
        )

    return errors


if __name__ == "__main__":
    sys.exit(main())
