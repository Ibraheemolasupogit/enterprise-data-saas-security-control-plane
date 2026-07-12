"""Product Security dashboard page for deterministic offline outputs."""

import pandas as pd
import streamlit as st

from dashboard.product_security_helpers import (
    calculate_product_security_kpis,
    load_product_security_dashboard_data,
    missing_product_security_output_files,
    sort_top_product_security_risks,
)
from security_control_plane.product_security.champions.metrics import (
    calculate_findings_by_squad,
    calculate_open_critical_high_by_squad,
    calculate_overdue_findings_by_squad,
    find_repeated_vulnerability_categories,
    find_squads_without_security_champions,
)


def _count_frame(df: pd.DataFrame, column: str) -> pd.DataFrame:
    if df.empty or column not in df:
        return pd.DataFrame(columns=[column, "finding_count"])
    return (
        df[column]
        .fillna("Unassigned")
        .astype(str)
        .replace("", "Unassigned")
        .value_counts()
        .rename_axis(column)
        .reset_index(name="finding_count")
    )


def _dict_to_frame(values: dict[str, int], key_name: str) -> pd.DataFrame:
    return pd.DataFrame(
        [{key_name: key, "finding_count": value} for key, value in values.items()],
        columns=[key_name, "finding_count"],
    )


st.title("Product Security")
st.caption(
    "Offline Product Security, Security Champions, vulnerability management, "
    "and shift-left governance view."
)

missing_files = missing_product_security_output_files()
if missing_files:
    st.warning(
        "Product Security output files are missing. Run "
        "`bash scripts/run_product_security_pipeline.sh` first. Missing files: "
        + ", ".join(path.name for path in missing_files)
    )
    st.stop()

data = load_product_security_dashboard_data()
findings = data["findings"]
remediation = data["remediation"]
scorecard = data["scorecard"]
control_coverage = pd.DataFrame(data["control_coverage"])
threat_model = pd.DataFrame(data["threat_model"])
manifest = data["manifest"]
kpis = calculate_product_security_kpis(findings, scorecard)

st.subheader("Executive Product Security KPIs")
metric_columns = st.columns(5)
metric_columns[0].metric("Total Findings", kpis["total_findings"])
metric_columns[1].metric("Critical/High", kpis["critical_high_findings"])
metric_columns[2].metric(
    "Internet Critical/High",
    kpis["internet_facing_critical_high_findings"],
)
metric_columns[3].metric("Overdue", kpis["overdue_findings"])
metric_columns[4].metric("Awaiting Verification", kpis["findings_awaiting_verification"])

metric_columns = st.columns(4)
metric_columns[0].metric("Without Owners", kpis["findings_without_named_owners"])
metric_columns[1].metric("Average Risk", kpis["average_risk_score"])
metric_columns[2].metric("Squads", kpis["squads_represented"])
metric_columns[3].metric(
    "Champion Coverage",
    f"{kpis['security_champion_coverage_percentage']}%",
)

st.subheader("Highest-Risk Application Findings")
top_risks = sort_top_product_security_risks(findings)
st.dataframe(
    top_risks[
        [
            "priority",
            "risk_score",
            "application",
            "service",
            "source_tool",
            "title",
            "remediation_owner",
            "due_date",
            "lifecycle_status",
        ]
    ],
    width="stretch",
    hide_index=True,
)

st.subheader("Squad Ownership View")
squad_left, squad_right = st.columns(2)
with squad_left:
    st.write("Findings By Squad")
    findings_by_squad = _dict_to_frame(calculate_findings_by_squad(findings), "squad")
    st.bar_chart(findings_by_squad.set_index("squad")["finding_count"])
    st.dataframe(findings_by_squad, width="stretch", hide_index=True)

    st.write("Open Critical/High By Squad")
    open_ch_by_squad = _dict_to_frame(
        calculate_open_critical_high_by_squad(findings),
        "squad",
    )
    st.dataframe(open_ch_by_squad, width="stretch", hide_index=True)

with squad_right:
    st.write("Squad Security Scorecard")
    st.dataframe(scorecard, width="stretch", hide_index=True)

    st.write("Squads Without Security Champions")
    missing_champions = find_squads_without_security_champions(scorecard)
    st.dataframe(
        pd.DataFrame({"squad": missing_champions}) if missing_champions else pd.DataFrame(),
        width="stretch",
        hide_index=True,
    )

st.write("Overdue Findings By Squad")
st.dataframe(
    _dict_to_frame(calculate_overdue_findings_by_squad(findings), "squad"),
    width="stretch",
    hide_index=True,
)

st.subheader("Source Tool View")
source_left, source_right = st.columns(2)
with source_left:
    st.write("Findings By Source Tool")
    st.dataframe(_count_frame(findings, "source_tool"), width="stretch", hide_index=True)

    st.write("Findings By Tool Category")
    st.dataframe(_count_frame(findings, "tool_category"), width="stretch", hide_index=True)

    st.write("Repeated Vulnerability Categories")
    st.dataframe(
        _dict_to_frame(find_repeated_vulnerability_categories(findings), "finding_type"),
        width="stretch",
        hide_index=True,
    )

with source_right:
    st.write("Findings By CWE")
    st.dataframe(_count_frame(findings, "cwe"), width="stretch", hide_index=True)

    st.write("Findings By OWASP Category")
    st.dataframe(_count_frame(findings, "owasp_category"), width="stretch", hide_index=True)

st.subheader("Threat Model And Secure Design Review")
tm_left, tm_right = st.columns(2)
with tm_left:
    st.write("Risks Without Required Controls")
    st.dataframe(
        threat_model[~threat_model["required_controls"].fillna("").astype(str).str.strip().astype(bool)],
        width="stretch",
        hide_index=True,
    )

    st.write("Risks Without Owners")
    st.dataframe(
        threat_model[~threat_model["owner"].fillna("").astype(str).str.strip().astype(bool)],
        width="stretch",
        hide_index=True,
    )

with tm_right:
    st.write("Risks By Threat Category")
    st.dataframe(_count_frame(threat_model, "threat_category"), width="stretch", hide_index=True)

    st.write("Risks By Status")
    st.dataframe(_count_frame(threat_model, "status"), width="stretch", hide_index=True)

st.write("Mapped Threat-Model Risk Register")
st.dataframe(threat_model, width="stretch", hide_index=True)

st.subheader("Remediation And Verification")
remediation_left, remediation_right = st.columns(2)
with remediation_left:
    st.write("Overdue Findings")
    st.dataframe(
        remediation[remediation["sla_status"] == "Overdue"],
        width="stretch",
        hide_index=True,
    )

    st.write("Due Soon Findings")
    st.dataframe(
        remediation[remediation["sla_status"] == "Due Soon"],
        width="stretch",
        hide_index=True,
    )

with remediation_right:
    st.write("Findings Awaiting Verification")
    st.dataframe(
        findings[~findings["verification_status"].isin(["passed", "not_required"])],
        width="stretch",
        hide_index=True,
    )

    st.write("Resolved But Not Verified")
    st.dataframe(
        findings[
            (findings["lifecycle_status"] == "resolved")
            & (findings["verification_status"] != "passed")
        ],
        width="stretch",
        hide_index=True,
    )

st.write("Risk Accepted Findings")
st.dataframe(
    findings[findings["lifecycle_status"] == "risk_accepted"],
    width="stretch",
    hide_index=True,
)

st.subheader("Control Coverage")
coverage_gaps = control_coverage[control_coverage["coverage_status"] != "Covered"]
st.dataframe(control_coverage, width="stretch", hide_index=True)
st.write("Coverage Gaps")
st.dataframe(coverage_gaps, width="stretch", hide_index=True)

st.subheader("Evidence Manifest")
manifest_summary = {
    "generated_at": manifest.get("generated_at"),
    "pipeline_name": manifest.get("pipeline_name"),
    "pipeline_version": manifest.get("pipeline_version"),
    "source_file_count": len(manifest.get("source_files_used", [])),
}
st.json(manifest_summary)

st.write("Generated Artifacts")
artifacts = pd.DataFrame(manifest.get("artifacts", []))
if not artifacts.empty:
    artifacts["checksum_present"] = artifacts["checksum"].fillna("").astype(str).str.len() > 0
st.dataframe(artifacts, width="stretch", hide_index=True)

st.write("Source Files Used")
st.dataframe(
    pd.DataFrame({"source_file": manifest.get("source_files_used", [])}),
    width="stretch",
    hide_index=True,
)
