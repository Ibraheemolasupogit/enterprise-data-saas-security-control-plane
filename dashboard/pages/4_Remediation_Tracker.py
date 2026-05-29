"""Remediation tracker dashboard."""

import streamlit as st

from dashboard.dashboard_helpers import count_by_column, load_dashboard_data, missing_output_files


st.title("Remediation Tracker")

missing_files = missing_output_files()
if missing_files:
    st.warning(
        "Dashboard output files are missing. Run `scripts/run_pipeline.sh` first. Missing files: "
        + ", ".join(path.name for path in missing_files)
    )
    st.stop()

tracker = load_dashboard_data()["remediation_tracker"]

left, middle, right = st.columns(3)
with left:
    st.subheader("Findings By Owner")
    st.dataframe(count_by_column(tracker, "remediation_owner"), width="stretch", hide_index=True)

with middle:
    st.subheader("Findings By Status")
    st.dataframe(count_by_column(tracker, "status"), width="stretch", hide_index=True)

with right:
    st.subheader("SLA Status Summary")
    sla_counts = count_by_column(tracker, "sla_status")
    st.bar_chart(sla_counts.set_index("sla_status")["finding_count"])
    st.dataframe(sla_counts, width="stretch", hide_index=True)

st.subheader("Overdue Findings")
st.dataframe(
    tracker[tracker["sla_status"] == "Overdue"],
    width="stretch",
    hide_index=True,
)

st.subheader("Due Soon Findings")
st.dataframe(
    tracker[tracker["sla_status"] == "Due Soon"],
    width="stretch",
    hide_index=True,
)

st.subheader("Remediation Tracker")
st.dataframe(tracker, width="stretch", hide_index=True)
