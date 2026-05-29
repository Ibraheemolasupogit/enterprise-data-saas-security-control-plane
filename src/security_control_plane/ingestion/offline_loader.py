"""Offline JSON ingestion for source findings."""

import json
from pathlib import Path
from typing import Any


def load_json_findings(path: str | Path) -> list[dict[str, Any]]:
    """Load a list of raw findings from an offline JSON file."""

    input_path = Path(path)
    with input_path.open("r", encoding="utf-8") as file:
        payload = json.load(file)

    if not isinstance(payload, list):
        raise ValueError(f"Expected a JSON array of findings in {input_path}")

    findings: list[dict[str, Any]] = []
    for index, item in enumerate(payload):
        if not isinstance(item, dict):
            raise ValueError(f"Expected finding at index {index} in {input_path} to be an object")
        findings.append(item)

    return findings
