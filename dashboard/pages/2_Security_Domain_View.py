"""Security domain dashboard."""

import streamlit as st

from dashboard.dashboard_helpers import (
    average_risk_by_column,
    filter_dataframe,
    load_dashboard_data,
    missing_output_files,
)


st.title("Security Domain View")

missing_files = missing_output_files()
if missing_files:
    st.warning(
        "Dashboard output files are missing. Run `scripts/run_pipeline.sh` first. Missing files: "
        + ", ".join(path.name for path in missing_files)
    )
    st.stop()

findings = load_dashboard_data()["unified_findings"]

source_domains = sorted(value for value in findings["source_domain"].unique() if value)
severities = sorted(value for value in findings["severity"].unique() if value)

filter_columns = st.columns(2)
selected_domains = filter_columns[0].multiselect("Source Domain", source_domains, default=source_domains)
selected_severities = filter_columns[1].multiselect("Severity", severities, default=severities)

filtered = filter_dataframe(
    findings,
    {"source_domain": selected_domains, "severity": selected_severities},
)

tab_saas, tab_data, tab_iam = st.tabs(
    ["SaaS Security", "Data Platform Security", "Identity Governance"]
)
with tab_saas:
    st.dataframe(
        filtered[filtered["source_domain"] == "SaaS Security"],
        width="stretch",
        hide_index=True,
    )
with tab_data:
    st.dataframe(
        filtered[filtered["source_domain"] == "Data Platform Security"],
        width="stretch",
        hide_index=True,
    )
with tab_iam:
    st.dataframe(
        filtered[filtered["source_domain"] == "Identity Governance"],
        width="stretch",
        hide_index=True,
    )

left, right = st.columns(2)
with left:
    st.subheader("Risk By Source System")
    by_system = average_risk_by_column(filtered, "source_system")
    st.dataframe(by_system, width="stretch", hide_index=True)

    st.subheader("Risk By Source Repo")
    by_repo = average_risk_by_column(filtered, "source_repo")
    st.dataframe(by_repo, width="stretch", hide_index=True)

with right:
    st.subheader("Risk By Category")
    by_category = average_risk_by_column(filtered, "category")
    st.bar_chart(by_category.set_index("category")["average_risk_score"])
    st.dataframe(by_category, width="stretch", hide_index=True)
