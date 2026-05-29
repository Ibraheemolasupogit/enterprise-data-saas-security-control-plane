# Evidence Model

Evidence completeness is scored from 0 to 100 using simple checks that are easy to explain.

## Completeness Checks

Each finding receives credit for:

- Evidence exists.
- `resource_id` exists and is not `Unknown`.
- Recommendation exists.
- Control mapping exists.
- Remediation owner exists and is not `Unassigned`.

## Outputs

Evidence quality appears in:

- `outputs/unified_findings.csv`
- Streamlit Evidence Quality page
- `reports/compliance_evidence_pack.md`

## Future Enhancements

- Evidence freshness age.
- Source reliability.
- Screenshot or file attachment references.
- Control test result status.
- Evidence reviewer and approval workflow.
