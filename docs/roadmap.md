# Roadmap

## Phase 1: Offline MVP Completed

Implemented:

- Offline JSON ingestion.
- Unified finding schema and validation.
- Evidence, risk, and remediation enrichment.
- SQLite storage.
- CSV/JSON exports.
- Markdown reports and evidence pack.
- Streamlit dashboard over generated outputs.

## Phase 2: Historical Storage And Trend Analysis

- Preserve scan runs over time.
- Add trend views for risk score, evidence quality, and SLA ageing.
- Detect new, recurring, and remediated findings.

## Phase 3: Direct Connectors

- Add carefully scoped connectors behind interface boundaries.
- Start with mocked tests and synthetic fixtures.
- Candidate sources: SaaS admin exports, Snowflake metadata, IAM reviews, ticketing/evidence systems.

## Phase 4: FastAPI/PostgreSQL/Docker

- Add API service layer.
- Move from SQLite to PostgreSQL.
- Containerise local deployment.
- Add authentication and role-aware access patterns.

## Phase 5: SIEM/Power BI/Azure Export

- Export datasets for Power BI.
- Emit operational summaries to SIEM or data lake destinations.
- Add Azure-friendly deployment and identity patterns.

## Phase 6: Advanced Analytics And Exposure-Chain Analysis

- Correlate SaaS, IAM, and data-platform findings.
- Identify exposure chains across identity, data, and configuration paths.
- Add prioritisation models using impact, privilege, evidence quality, and remediation age.
