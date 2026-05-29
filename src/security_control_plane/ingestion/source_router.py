"""Source routing for offline Milestone 2 ingestion."""

from pathlib import Path
from typing import Any

from security_control_plane.ingestion.offline_loader import load_json_findings
from security_control_plane.utils.config_loader import load_yaml_config


def load_offline_sources(settings_path: str | Path = "config/settings.yaml") -> dict[str, list[dict[str, Any]]]:
    """Load configured offline finding sources from settings.yaml."""

    settings_file = Path(settings_path)
    settings = load_yaml_config(settings_file)
    source_configs = settings.get("offline_sources", [])

    if not isinstance(source_configs, list) or not source_configs:
        raise ValueError("settings.yaml must define at least one offline source")

    repo_root = settings_file.parent.parent
    routed_findings: dict[str, list[dict[str, Any]]] = {}

    for source_config in source_configs:
        if not isinstance(source_config, dict):
            raise ValueError("Each offline source configuration must be an object")

        source = source_config.get("source")
        input_path = source_config.get("input_path")
        if not source or not input_path:
            raise ValueError("Each offline source requires source and input_path")

        resolved_path = Path(input_path)
        if not resolved_path.is_absolute():
            resolved_path = repo_root / resolved_path

        raw_findings = load_json_findings(resolved_path)
        routed_findings[str(source)] = [
            {**finding, "source": finding.get("source", source)} for finding in raw_findings
        ]

    return routed_findings
