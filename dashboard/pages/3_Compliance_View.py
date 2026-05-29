"""Compliance dashboard."""

import streamlit as st

from dashboard.dashboard_helpers import count_by_column, load_dashboard_data, missing_output_files


st.title("Compliance View")

missing_files = missing_output_files()
if missing_files:
    st.warning(
        "Dashboard output files are missing. Run `scripts/run_pipeline.sh` first. Missing files: "
        + ", ".join(path.name for path in missing_files)
    )
    st.stop()

data = load_dashboard_data()
findings = data["unified_findings"]
control_summary = data["control_mapping_summary"]

left, middle, right = st.columns(3)
with left:
    st.subheader("Findings By CIS Control")
    st.dataframe(count_by_column(findings, "cis_control"), width="stretch", hide_index=True)

with middle:
    st.subheader("Findings By NIST Category")
    st.dataframe(count_by_column(findings, "nist_category"), width="stretch", hide_index=True)

with right:
    st.subheader("Findings By ISO Domain")
    st.dataframe(count_by_column(findings, "iso_domain"), width="stretch", hide_index=True)

st.subheader("Unmapped Findings")
mapping_columns = ["cis_control", "nist_category", "iso_domain"]
unmapped_mask = findings[mapping_columns].astype(str).apply(
    lambda row: all(value.strip() in {"", "Unmapped"} for value in row),
    axis=1,
)
st.dataframe(
    findings.loc[
        unmapped_mask,
        ["finding_id", "title", "severity", "source_domain", "source_repo", "category"],
    ],
    width="stretch",
    hide_index=True,
)

st.subheader("Control Mapping Summary")
st.dataframe(control_summary, width="stretch", hide_index=True)
