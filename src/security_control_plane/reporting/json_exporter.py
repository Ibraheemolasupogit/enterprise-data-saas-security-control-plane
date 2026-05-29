"""JSON export helpers for pipeline outputs."""

import json
from pathlib import Path

from security_control_plane.models.finding import UnifiedFinding


def export_unified_findings_json(findings: list[UnifiedFinding], output_dir: str | Path) -> Path:
    """Export unified findings to outputs/unified_findings.json."""

    output_path = Path(output_dir) / "unified_findings.json"
    output_path.parent.mkdir(parents=True, exist_ok=True)
    payload = [finding.model_dump(mode="json") for finding in findings]
    output_path.write_text(json.dumps(payload, indent=2, sort_keys=True), encoding="utf-8")
    return output_path
