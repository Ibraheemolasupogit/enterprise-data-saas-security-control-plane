"""Tests for offline threat-model and secure design review ingestion."""

from pathlib import Path

import pytest

from security_control_plane.product_security.models.threat_model import ThreatModelRisk
from security_control_plane.product_security.threat_model.ingestion import (
    load_secure_design_review_risks,
    load_threat_model_risks,
)


ROOT = Path(__file__).resolve().parents[1]


def test_threat_model_fixture_loads_into_risks() -> None:
    risks = load_threat_model_risks(ROOT / "data/input/threat_model_findings.json")

    assert len(risks) == 1
    assert isinstance(risks[0], ThreatModelRisk)
    assert risks[0].threat_id == "TM-001"


def test_secure_design_review_fixture_loads_into_risks() -> None:
    risks = load_secure_design_review_risks(
        ROOT / "data/input/secure_design_review_findings.json"
    )

    assert len(risks) == 1
    assert risks[0].threat_id == "APPSEC-SDR-001"
    assert risks[0].required_controls == "Document abuse cases and add validation checks before launch."


def test_list_payloads_are_supported(tmp_path) -> None:
    path = tmp_path / "risks.json"
    path.write_text(
        """
        [
          {
            "threat_id": "TM-LIST-001",
            "asset": "api",
            "threat_category": "Tampering",
            "threat_scenario": "Input is modified across a trust boundary.",
            "likelihood": "Medium",
            "impact": "High",
            "required_controls": "Validate signed payloads",
            "owner": "owner@example.invalid",
            "squad": "platform",
            "application": "app",
            "service": "api",
            "status": "open"
          }
        ]
        """,
        encoding="utf-8",
    )

    assert load_threat_model_risks(path)[0].threat_id == "TM-LIST-001"


@pytest.mark.parametrize("key", ["risks", "threats", "findings", "design_risks"])
def test_dict_payload_record_keys_are_supported(tmp_path, key: str) -> None:
    path = tmp_path / f"{key}.json"
    path.write_text(
        f"""
        {{
          "{key}": [
            {{
              "threat_id": "TM-DICT-001",
              "asset": "api",
              "threat_category": "Information Disclosure",
              "threat_scenario": "Sensitive response data crosses a boundary.",
              "likelihood": "Low",
              "impact": "High",
              "required_controls": "Response filtering",
              "owner": "owner@example.invalid",
              "squad": "platform",
              "application": "app",
              "service": "api",
              "status": "triaged"
            }}
          ]
        }}
        """,
        encoding="utf-8",
    )

    assert load_threat_model_risks(path)[0].status == "triaged"


def test_unsupported_payload_structure_raises_clear_error(tmp_path) -> None:
    path = tmp_path / "unsupported.json"
    path.write_text('{"unexpected": []}', encoding="utf-8")

    with pytest.raises(ValueError, match="Unsupported threat-model payload structure"):
        load_threat_model_risks(path)


def test_empty_list_returns_empty_list(tmp_path) -> None:
    path = tmp_path / "empty.json"
    path.write_text("[]", encoding="utf-8")

    assert load_threat_model_risks(path) == []

