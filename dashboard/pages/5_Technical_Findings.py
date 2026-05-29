"""Technical findings dashboard."""

import streamlit as st

from dashboard.dashboard_helpers import filter_dataframe, load_dashboard_data, missing_output_files


st.title("Technical Findings")

missing_files = missing_output_files()
if missing_files:
    st.warning(
        "Dashboard output files are missing. Run `scripts/run_pipeline.sh` first. Missing files: "
        + ", ".join(path.name for path in missing_files)
    )
    st.stop()

findings = load_dashboard_data()["unified_findings"]

search = st.text_input("Search findings", "")

filter_columns = st.columns(5)
filter_fields = ["severity", "source_domain", "source_repo", "status", "category"]
selected_filters = {}
for index, field in enumerate(filter_fields):
    values = sorted(value for value in findings[field].astype(str).unique() if value)
    selected_filters[field] = filter_columns[index].multiselect(
        field.replace("_", " ").title(),
        values,
        default=values,
    )

filtered = filter_dataframe(findings, selected_filters)
if search:
    search_value = search.lower()
    filtered = filtered[
        filtered.astype(str).apply(
            lambda row: row.str.lower().str.contains(search_value, regex=False).any(),
            axis=1,
        )
    ]

display_columns = [
    "finding_id",
    "title",
    "severity",
    "risk_score",
    "source_domain",
    "source_repo",
    "source_system",
    "category",
    "status",
    "resource_type",
    "resource_name",
    "resource_id",
    "cis_control",
    "nist_category",
    "iso_domain",
    "evidence_completeness_score",
    "recommendation",
    "remediation_owner",
]

st.dataframe(
    filtered[[column for column in display_columns if column in filtered]],
    width="stretch",
    hide_index=True,
)
