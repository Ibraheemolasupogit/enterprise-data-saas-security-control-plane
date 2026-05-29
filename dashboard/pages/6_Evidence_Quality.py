"""Evidence quality dashboard."""

import streamlit as st

from dashboard.dashboard_helpers import (
    load_dashboard_data,
    low_evidence_findings,
    missing_or_unknown,
    missing_output_files,
)


st.title("Evidence Quality")

missing_files = missing_output_files()
if missing_files:
    st.warning(
        "Dashboard output files are missing. Run `scripts/run_pipeline.sh` first. Missing files: "
        + ", ".join(path.name for path in missing_files)
    )
    st.stop()

findings = load_dashboard_data()["unified_findings"]
evidence_average = 0.0
if "evidence_completeness_score" in findings:
    evidence_average = round(float(findings["evidence_completeness_score"].mean()), 2)

st.metric("Average Evidence Completeness Score", evidence_average)

st.subheader("Low Evidence Completeness")
st.dataframe(low_evidence_findings(findings), width="stretch", hide_index=True)

st.subheader("Missing Resource IDs")
st.dataframe(missing_or_unknown(findings, "resource_id"), width="stretch", hide_index=True)

st.subheader("Missing Recommendations")
st.dataframe(missing_or_unknown(findings, "recommendation", ""), width="stretch", hide_index=True)

st.subheader("Missing Control Mappings")
mapping_columns = ["cis_control", "nist_category", "iso_domain"]
missing_mapping_mask = findings[mapping_columns].astype(str).apply(
    lambda row: all(value.strip() in {"", "Unmapped"} for value in row),
    axis=1,
)
st.dataframe(findings[missing_mapping_mask], width="stretch", hide_index=True)

st.subheader("Missing Owners")
st.dataframe(
    missing_or_unknown(findings, "remediation_owner", "Unassigned"),
    width="stretch",
    hide_index=True,
)
