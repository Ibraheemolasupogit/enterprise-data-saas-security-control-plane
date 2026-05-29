"""Shared data loading and display helpers for the Streamlit dashboard."""

from pathlib import Path
from typing import Any

import pandas as pd


REPO_ROOT = Path(__file__).resolve().parents[1]
DEFAULT_OUTPUT_DIR = REPO_ROOT / "outputs"

REQUIRED_OUTPUT_FILES = {
    "unified_findings": "unified_findings.csv",
    "risk_score_summary": "risk_score_summary.csv",
    "control_mapping_summary": "control_mapping_summary.csv",
    "remediation_tracker": "remediation_tracker.csv",
}

SEVERITY_ORDER = ["Critical", "High", "Medium", "Low", "Info"]


def expected_output_paths(output_dir: str | Path = DEFAULT_OUTPUT_DIR) -> dict[str, Path]:
    """Return expected dashboard output paths."""

    base_path = Path(output_dir)
    return {name: base_path / filename for name, filename in REQUIRED_OUTPUT_FILES.items()}


def missing_output_files(output_dir: str | Path = DEFAULT_OUTPUT_DIR) -> list[Path]:
    """Return missing output files required by the dashboard."""

    return [path for path in expected_output_paths(output_dir).values() if not path.exists()]


def load_dashboard_data(output_dir: str | Path = DEFAULT_OUTPUT_DIR) -> dict[str, pd.DataFrame]:
    """Load generated offline dashboard CSV files."""

    missing_files = missing_output_files(output_dir)
    if missing_files:
        missing_names = ", ".join(path.name for path in missing_files)
        raise FileNotFoundError(
            f"Missing dashboard output files: {missing_names}. Run the offline pipeline first."
        )

    return {
        name: pd.read_csv(path).fillna("")
        for name, path in expected_output_paths(output_dir).items()
    }


def calculate_kpis(findings: pd.DataFrame, remediation: pd.DataFrame | None = None) -> dict[str, Any]:
    """Calculate executive KPI values from dashboard data."""

    if findings.empty:
        return {
            "total_findings": 0,
            "open_findings": 0,
            "critical_findings": 0,
            "high_findings": 0,
            "average_risk_score": 0.0,
            "evidence_completeness_average": 0.0,
            "overdue_findings": 0,
        }

    status_series = _column(findings, "status")
    severity_series = _column(findings, "severity")
    risk_scores = pd.to_numeric(_column(findings, "risk_score"), errors="coerce").fillna(0)
    evidence_scores = pd.to_numeric(
        _column(findings, "evidence_completeness_score"),
        errors="coerce",
    ).fillna(0)

    overdue_findings = 0
    if remediation is not None and not remediation.empty and "sla_status" in remediation:
        overdue_findings = int((remediation["sla_status"] == "Overdue").sum())
    elif "sla_status" in findings:
        overdue_findings = int((findings["sla_status"] == "Overdue").sum())

    return {
        "total_findings": int(len(findings)),
        "open_findings": int((status_series == "Open").sum()),
        "critical_findings": int((severity_series == "Critical").sum()),
        "high_findings": int((severity_series == "High").sum()),
        "average_risk_score": round(float(risk_scores.mean()), 2),
        "evidence_completeness_average": round(float(evidence_scores.mean()), 2),
        "overdue_findings": overdue_findings,
    }


def top_risks(findings: pd.DataFrame, limit: int = 10) -> pd.DataFrame:
    """Return the top risk findings."""

    if findings.empty:
        return findings
    working = findings.copy()
    working["risk_score"] = pd.to_numeric(working.get("risk_score", 0), errors="coerce").fillna(0)
    return working.sort_values(["risk_score", "severity"], ascending=[False, True]).head(limit)


def count_by_column(dataframe: pd.DataFrame, column: str) -> pd.DataFrame:
    """Return counts grouped by a column."""

    if dataframe.empty or column not in dataframe:
        return pd.DataFrame(columns=[column, "finding_count"])
    grouped = dataframe.groupby(column, dropna=False).size().reset_index(name="finding_count")
    return grouped.sort_values("finding_count", ascending=False)


def average_risk_by_column(dataframe: pd.DataFrame, column: str) -> pd.DataFrame:
    """Return average risk and finding counts grouped by a column."""

    if dataframe.empty or column not in dataframe:
        return pd.DataFrame(columns=[column, "finding_count", "average_risk_score"])
    working = dataframe.copy()
    working["risk_score"] = pd.to_numeric(working.get("risk_score", 0), errors="coerce").fillna(0)
    grouped = (
        working.groupby(column, dropna=False)
        .agg(finding_count=("finding_id", "count"), average_risk_score=("risk_score", "mean"))
        .reset_index()
    )
    grouped["average_risk_score"] = grouped["average_risk_score"].round(2)
    return grouped.sort_values(["average_risk_score", "finding_count"], ascending=False)


def filter_dataframe(dataframe: pd.DataFrame, filters: dict[str, list[str]]) -> pd.DataFrame:
    """Apply multi-select style filters to a dataframe."""

    filtered = dataframe.copy()
    for column, selected_values in filters.items():
        if selected_values and column in filtered:
            filtered = filtered[filtered[column].isin(selected_values)]
    return filtered


def low_evidence_findings(findings: pd.DataFrame, threshold: int = 60) -> pd.DataFrame:
    """Return findings below the evidence completeness threshold."""

    if findings.empty or "evidence_completeness_score" not in findings:
        return pd.DataFrame()
    working = findings.copy()
    working["evidence_completeness_score"] = pd.to_numeric(
        working["evidence_completeness_score"],
        errors="coerce",
    ).fillna(0)
    return working[working["evidence_completeness_score"] < threshold]


def missing_or_unknown(dataframe: pd.DataFrame, column: str, unknown_value: str = "Unknown") -> pd.DataFrame:
    """Return rows where a field is blank or an unknown placeholder."""

    if dataframe.empty or column not in dataframe:
        return pd.DataFrame()
    values = dataframe[column].astype(str).str.strip()
    return dataframe[(values == "") | (values.str.lower() == unknown_value.lower())]


def _column(dataframe: pd.DataFrame, column: str) -> pd.Series:
    if column not in dataframe:
        return pd.Series([""] * len(dataframe), index=dataframe.index)
    return dataframe[column]
