# Compliance Mapping

The MVP supports lightweight compliance mapping fields on each finding:

- `cis_control`
- `nist_category`
- `iso_domain`

The pipeline builds `control_mapping_summary.csv` and includes compliance sections in the evidence pack.

## Current Behaviour

- Findings can be grouped by CIS, NIST, ISO, and severity.
- Average risk score is calculated for each mapping group.
- Findings with no CIS, NIST, or ISO value are treated as unmapped.

## Why This Matters

Security teams often need to translate technical findings into control language for audit, risk committees, and control owners. This project shows that translation layer without over-claiming formal certification coverage.

## Future Enhancements

- Add a richer control catalog.
- Support multiple framework mappings per finding.
- Track evidence freshness and control testing status.
- Export audit packages by framework or business unit.
