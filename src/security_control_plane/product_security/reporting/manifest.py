"""Evidence manifest helpers for deterministic Product Security artifacts."""

import csv
import hashlib
import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Any


PIPELINE_NAME = "product-security-offline-pipeline"
PIPELINE_VERSION = "0.1.0"


def calculate_file_checksum(path: str | Path) -> str:
    """Calculate a stable SHA-256 checksum for an artifact."""

    digest = hashlib.sha256()
    with Path(path).open("rb") as file:
        for chunk in iter(lambda: file.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def build_product_security_evidence_manifest(
    output_paths: dict[str, str | Path],
    report_paths: dict[str, str | Path],
    generated_at: str | None = None,
    source_files: list[str | Path] | None = None,
) -> dict[str, Any]:
    """Build a manifest of generated Product Security evidence artifacts."""

    timestamp = generated_at or datetime.now(timezone.utc).replace(microsecond=0).isoformat()
    artifacts = []
    for artifact_type, artifact_path in sorted({**output_paths, **report_paths}.items()):
        path = Path(artifact_path)
        if path.name == "product-security-evidence-manifest.json":
            continue
        artifacts.append(
            {
                "artifact_path": path.as_posix(),
                "artifact_type": artifact_type,
                "checksum": calculate_file_checksum(path),
                "record_count": _record_count(path),
            }
        )

    return {
        "pipeline_name": PIPELINE_NAME,
        "pipeline_version": PIPELINE_VERSION,
        "generated_at": timestamp,
        "source_files_used": sorted(Path(path).as_posix() for path in source_files or []),
        "artifacts": artifacts,
    }


def write_product_security_evidence_manifest(manifest: dict[str, Any], path: str | Path) -> Path:
    """Write the Product Security evidence manifest as stable JSON."""

    output_path = Path(path)
    output_path.parent.mkdir(parents=True, exist_ok=True)
    output_path.write_text(json.dumps(manifest, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    return output_path


def _record_count(path: Path) -> int | None:
    if path.suffix == ".json":
        payload = json.loads(path.read_text(encoding="utf-8"))
        if isinstance(payload, list):
            return len(payload)
        if isinstance(payload, dict) and isinstance(payload.get("artifacts"), list):
            return len(payload["artifacts"])
        return None
    if path.suffix == ".csv":
        with path.open("r", encoding="utf-8", newline="") as file:
            return sum(1 for _ in csv.DictReader(file))
    return None
