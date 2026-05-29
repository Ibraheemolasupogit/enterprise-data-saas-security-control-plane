# Risk Scoring Model

The current MVP does not implement a complex risk formula. It stores and summarises `risk_score` values already present on normalised findings.

## Current Logic

- Risk score must be between 0 and 100.
- Average risk score is calculated across finding groups.
- Risk rating bands:
  - `Critical`: 90-100
  - `High`: 70-89
  - `Medium`: 40-69
  - `Low`: 10-39
  - `Info`: 0-9

## Grouped Summaries

Risk can be grouped by:

- Source domain
- Source repository
- Severity
- Category
- Remediation owner
- Compliance control

## Future Enhancements

Future scoring can combine severity, exposure, data sensitivity, privilege level, evidence quality, business criticality, and remediation age.
