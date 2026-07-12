# Streamlit Dashboard

Read-only dashboard for the offline Enterprise Data & SaaS Security Control Plane MVP.

## Run The Pipeline First

The dashboard reads generated CSV files from `outputs/`. Before launching Streamlit, run:

```bash
scripts/run_pipeline.sh
```

For the Product Security page, also run:

```bash
scripts/run_product_security_pipeline.sh
```

## Expected Files

The dashboard expects:

- `outputs/unified_findings.csv`
- `outputs/risk_score_summary.csv`
- `outputs/control_mapping_summary.csv`
- `outputs/remediation_tracker.csv`

The Product Security page expects:

- `outputs/product_security/normalised-product-security-findings.csv`
- `outputs/product_security/product-security-remediation-register.csv`
- `outputs/product_security/squad-security-scorecard.csv`
- `outputs/product_security/product-security-control-coverage.json`
- `outputs/product_security/threat-model-risk-register.json`
- `outputs/product_security/product-security-evidence-manifest.json`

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
- **Product Security**: AppSec, threat-model, remediation, Security Champions, control coverage, and evidence manifest views.

## Data Scope

All dashboard data is offline sample data generated from local JSON files configured in `config/settings.yaml` and `config/product_security.yaml`. The dashboard does not connect to Microsoft Graph, Snowflake, Salesforce, Dataiku, GitHub, scanners, SaaS APIs, ticketing systems, or any external system.

## Product Security Page

The Product Security page is designed for squad-facing and Security Champions review. It shows:

- executive Product Security KPIs
- highest-risk application findings
- squad ownership and champion coverage
- source tool and vulnerability category views
- threat-model and secure design review risks
- remediation, verification, and risk acceptance views
- secure SDLC control coverage
- evidence manifest checksums and record counts

The page is read-only and file-based. If Product Security artifacts are missing, run `bash scripts/run_product_security_pipeline.sh`.
