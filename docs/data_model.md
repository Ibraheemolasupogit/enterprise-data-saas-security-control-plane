# Data Model

The core model is `UnifiedFinding`, implemented with Pydantic in `src/security_control_plane/models/finding.py`.

## Unified Finding

Key fields:

- `finding_id`: stable finding identifier.
- `source`, `source_system`, `source_repo`, `source_domain`: source metadata.
- `title`, `description`, `category`: finding context.
- `severity`: `Critical`, `High`, `Medium`, `Low`, or `Info`.
- `risk_score`: integer from 0 to 100.
- `status`: `Open`, `In Progress`, `Risk Accepted`, `Remediated`, or `False Positive`.
- `control_id`, `cis_control`, `nist_category`, `iso_domain`: compliance mapping fields.
- `owner` or `remediation_owner`: remediation accountability.
- `resource_id`, `resource_name`, `resource_type`: affected object metadata.
- `evidence_completeness_score`, `recommendation`, `due_date`, `sla_status`: enrichment fields.

## Storage Tables

`findings` stores enriched unified findings in SQLite. `scan_runs` is available for future scan metadata and trend analysis.

## Export Datasets

The pipeline writes:

- `unified_findings.csv/json`
- `risk_score_summary.csv`
- `control_mapping_summary.csv`
- `remediation_tracker.csv`

These datasets are intentionally simple so they can feed dashboards, reports, or BI tools later.
