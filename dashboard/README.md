# Streamlit Dashboard

Read-only dashboard for the offline Enterprise Data & SaaS Security Control Plane MVP.

## Run The Pipeline First

The dashboard reads generated CSV files from `outputs/`. Before launching Streamlit, run:

```bash
scripts/run_pipeline.sh
```

## Expected Files

The dashboard expects:

- `outputs/unified_findings.csv`
- `outputs/risk_score_summary.csv`
- `outputs/control_mapping_summary.csv`
- `outputs/remediation_tracker.csv`

If any file is missing, the dashboard shows a warning telling the user to run the pipeline first.

## Launch

From the repository root:

```bash
PYTHONPATH=src streamlit run dashboard/streamlit_app.py
```

## Pages

- **Main dashboard**: executive KPIs, top risks, risk by domain, severity counts.
- **Executive Overview**: stakeholder summary view.
- **Security Domain View**: SaaS, data-platform, and IAM findings with filters.
- **Compliance View**: CIS, NIST, ISO, unmapped findings, and mapping summary.
- **Remediation Tracker**: owner, status, SLA, overdue, and due-soon views.
- **Technical Findings**: searchable and filterable findings table.
- **Evidence Quality**: evidence completeness and missing-field views.

## Data Scope

All dashboard data is offline sample data generated from local JSON files configured in `config/settings.yaml`. The dashboard does not connect to Microsoft Graph, Snowflake, Salesforce, Dataiku, GitHub, SaaS APIs, or any external system.
