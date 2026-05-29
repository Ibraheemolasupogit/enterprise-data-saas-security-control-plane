# Architecture

The control plane is an offline-first pipeline that turns fragmented security exports into a single set of enriched findings, local storage records, dashboard datasets, and stakeholder-ready reports.

## Flow

```text
Local JSON inputs
  -> source router
  -> normalisation
  -> validation
  -> evidence/risk/remediation enrichment
  -> SQLite storage
  -> CSV/JSON exports
  -> markdown reports
  -> Streamlit dashboard
```

## Components

- `ingestion`: reads local JSON files listed in `config/settings.yaml`.
- `normalization`: maps source-specific fields into `UnifiedFinding`.
- `validation`: enforces required fields, allowed severity/status values, and risk score bounds.
- `scoring`: calculates risk summaries and evidence completeness scores.
- `remediation`: calculates SLA status and builds tracker rows.
- `compliance`: groups findings by CIS, NIST, ISO, and unmapped status.
- `storage`: persists enriched findings to local SQLite.
- `reporting`: exports JSON, CSV, and markdown reports.
- `dashboard`: reads generated CSV files and renders Streamlit views.

## Design Principles

- Offline by default.
- No secrets or real customer data.
- Clear schemas over clever transformations.
- Modular boundaries so future connectors can be added safely.
- Outputs useful to both technical and non-technical stakeholders.
