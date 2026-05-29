"""Main Streamlit dashboard for offline security control plane outputs."""

import streamlit as st

from dashboard.dashboard_helpers import (
    average_risk_by_column,
    calculate_kpis,
    count_by_column,
    load_dashboard_data,
    missing_output_files,
    top_risks,
)


st.set_page_config(page_title="Security Control Plane", layout="wide")
st.title("Enterprise Data & SaaS Security Control Plane")
st.caption(
    "Offline executive dashboard for unified SaaS, data-platform, IAM, compliance, "
    "evidence, and remediation findings."
)

missing_files = missing_output_files()
if missing_files:
    st.warning(
        "Dashboard output files are missing. Run `scripts/run_pipeline.sh` first, then refresh "
        "this page. Missing files: " + ", ".join(path.name for path in missing_files)
    )
    st.stop()

data = load_dashboard_data()
findings = data["unified_findings"]
remediation = data["remediation_tracker"]
kpis = calculate_kpis(findings, remediation)

metric_columns = st.columns(7)
metric_columns[0].metric("Total Findings", kpis["total_findings"])
metric_columns[1].metric("Open Findings", kpis["open_findings"])
metric_columns[2].metric("Critical Findings", kpis["critical_findings"])
metric_columns[3].metric("High Findings", kpis["high_findings"])
metric_columns[4].metric("Average Risk Score", kpis["average_risk_score"])
metric_columns[5].metric("Evidence Avg", kpis["evidence_completeness_average"])
metric_columns[6].metric("Overdue Findings", kpis["overdue_findings"])

left, right = st.columns(2)
with left:
    st.subheader("Risk By Source Domain")
    domain_risk = average_risk_by_column(findings, "source_domain")
    st.bar_chart(domain_risk.set_index("source_domain")["average_risk_score"])
    st.dataframe(domain_risk, width="stretch", hide_index=True)

with right:
    st.subheader("Findings By Severity")
    severity_counts = count_by_column(findings, "severity")
    st.bar_chart(severity_counts.set_index("severity")["finding_count"])
    st.dataframe(severity_counts, width="stretch", hide_index=True)

st.subheader("Top 10 Risks")
st.dataframe(
    top_risks(findings)[
        [
            "finding_id",
            "title",
            "severity",
            "risk_score",
            "source_domain",
            "source_repo",
            "category",
            "status",
        ]
    ],
    width="stretch",
    hide_index=True,
)
