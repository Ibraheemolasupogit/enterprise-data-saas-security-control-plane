# Dashboard

Streamlit dashboard for the offline Enterprise Data & SaaS Security Control Plane outputs.

## Run The Pipeline First

The dashboard reads generated CSV files from `outputs/`. Before launching Streamlit, run:

```bash
scripts/run_pipeline.sh
```

This creates or refreshes:

- `outputs/unified_findings.csv`
- `outputs/risk_score_summary.csv`
- `outputs/control_mapping_summary.csv`
- `outputs/remediation_tracker.csv`

## Launch Streamlit

From the repository root:

```bash
PYTHONPATH=src streamlit run dashboard/streamlit_app.py
```

## Dashboard Pages

- Executive Overview
- Security Domain View
- Compliance View
- Remediation Tracker
- Technical Findings
- Evidence Quality

## Data Scope

All dashboard data is offline sample data generated from local JSON files configured in `config/settings.yaml`. The dashboard does not connect to Microsoft Graph, Snowflake, Salesforce, Dataiku, GitHub, SaaS APIs, or any external system.
