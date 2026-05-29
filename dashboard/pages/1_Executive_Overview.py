"""Executive overview dashboard."""

import streamlit as st

from dashboard.dashboard_helpers import (
    average_risk_by_column,
    calculate_kpis,
    count_by_column,
    load_dashboard_data,
    missing_output_files,
    top_risks,
)


st.title("Executive Overview")

missing_files = missing_output_files()
if missing_files:
    st.warning(
        "Dashboard output files are missing. Run `scripts/run_pipeline.sh` first. Missing files: "
        + ", ".join(path.name for path in missing_files)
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

with right:
    st.subheader("Findings By Severity")
    severity_counts = count_by_column(findings, "severity")
    st.bar_chart(severity_counts.set_index("severity")["finding_count"])

if "status" in findings:
    st.subheader("Open Vs Closed Findings")
    status_counts = count_by_column(findings, "status")
    st.bar_chart(status_counts.set_index("status")["finding_count"])

st.subheader("Top 10 Risks")
st.dataframe(top_risks(findings), width="stretch", hide_index=True)
