"""Dashboard helpers for Product Security offline outputs."""

import json
from pathlib import Path
from typing import Any

import pandas as pd

from security_control_plane.product_security.champions.metrics import (
    calculate_owner_assignment_rate,
    calculate_security_champion_coverage,
)


PRODUCT_SECURITY_OUTPUT_FILES = {
    "findings": "normalised-product-security-findings.csv",
    "remediation": "product-security-remediation-register.csv",
    "scorecard": "squad-security-scorecard.csv",
    "control_coverage": "product-security-control-coverage.json",
    "threat_model": "threat-model-risk-register.json",
    "manifest": "product-security-evidence-manifest.json",
}


def missing_product_security_output_files(
    output_dir: str | Path = "outputs/product_security",
) -> list[Path]:
    """Return missing Product Security dashboard input files."""

    base_path = Path(output_dir)
    return [
        base_path / filename
        for filename in PRODUCT_SECURITY_OUTPUT_FILES.values()
        if not (base_path / filename).exists()
    ]


def load_product_security_csv(path: str | Path) -> pd.DataFrame:
    """Load a Product Security CSV output."""

    return pd.read_csv(path)


def load_product_security_json(path: str | Path) -> Any:
    """Load a Product Security JSON output."""

    return json.loads(Path(path).read_text(encoding="utf-8"))


def load_product_security_dashboard_data(
    output_dir: str | Path = "outputs/product_security",
) -> dict[str, Any]:
    """Load all Product Security dashboard inputs."""

    base_path = Path(output_dir)
    return {
        "findings": load_product_security_csv(base_path / PRODUCT_SECURITY_OUTPUT_FILES["findings"]),
        "remediation": load_product_security_csv(
            base_path / PRODUCT_SECURITY_OUTPUT_FILES["remediation"]
        ),
        "scorecard": load_product_security_csv(base_path / PRODUCT_SECURITY_OUTPUT_FILES["scorecard"]),
        "control_coverage": load_product_security_json(
            base_path / PRODUCT_SECURITY_OUTPUT_FILES["control_coverage"]
        ),
        "threat_model": load_product_security_json(
            base_path / PRODUCT_SECURITY_OUTPUT_FILES["threat_model"]
        ),
        "manifest": load_product_security_json(base_path / PRODUCT_SECURITY_OUTPUT_FILES["manifest"]),
    }


def calculate_product_security_kpis(
    findings_df: pd.DataFrame,
    scorecard_df: pd.DataFrame,
) -> dict[str, float | int]:
    """Calculate Product Security dashboard KPI values."""

    if findings_df.empty:
        return {
            "total_findings": 0,
            "critical_high_findings": 0,
            "internet_facing_critical_high_findings": 0,
            "overdue_findings": 0,
            "findings_awaiting_verification": 0,
            "findings_without_named_owners": 0,
            "average_risk_score": 0.0,
            "squads_represented": 0,
            "security_champion_coverage_percentage": calculate_security_champion_coverage(
                scorecard_df
            ),
        }

    critical_high = findings_df["normalised_severity"].isin(["Critical", "High"])
    owner_assigned_rate = calculate_owner_assignment_rate(findings_df)
    return {
        "total_findings": int(len(findings_df)),
        "critical_high_findings": int(critical_high.sum()),
        "internet_facing_critical_high_findings": int(
            (
                critical_high
                & findings_df["internet_exposure"].astype(str).str.lower().eq("true")
            ).sum()
        ),
        "overdue_findings": int((findings_df.get("sla_status", "") == "Overdue").sum()),
        "findings_awaiting_verification": int(
            (~findings_df["verification_status"].isin(["passed", "not_required"])).sum()
        ),
        "findings_without_named_owners": int(
            len(findings_df) - round((owner_assigned_rate / 100) * len(findings_df))
        ),
        "average_risk_score": round(float(findings_df["risk_score"].mean()), 2),
        "squads_represented": int(findings_df["squad"].fillna("Unassigned").nunique()),
        "security_champion_coverage_percentage": calculate_security_champion_coverage(scorecard_df),
    }


def sort_top_product_security_risks(
    findings_df: pd.DataFrame,
    limit: int = 10,
) -> pd.DataFrame:
    """Return highest-risk Product Security findings."""

    if findings_df.empty:
        return findings_df
    priority_order = {"P0": 0, "P1": 1, "P2": 2, "P3": 3, "P4": 4}
    sorted_df = findings_df.assign(
        _priority_rank=findings_df["priority"].map(priority_order).fillna(99)
    ).sort_values(
        by=["_priority_rank", "risk_score", "application", "service", "finding_id"],
        ascending=[True, False, True, True, True],
    )
    return sorted_df.drop(columns=["_priority_rank"]).head(limit)
