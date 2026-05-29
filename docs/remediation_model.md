# Remediation Model

The remediation model turns findings into owner-driven action items.

## Current Fields

- `remediation_owner`
- `status`
- `due_date`
- `sla_status`
- `recommendation`
- `risk_score`
- `severity`

## SLA Status Logic

- `Remediated` findings return `Closed`.
- Missing due dates return `No Due Date`.
- Past due dates return `Overdue`.
- Due dates within 7 days return `Due Soon`.
- Later due dates return `Within SLA`.

## SLA Targets

- Critical: 7 days
- High: 14 days
- Medium: 30 days
- Low: 60 days
- Info: 90 days

## Outputs

The pipeline generates `outputs/remediation_tracker.csv` and `reports/remediation_plan.md`.
