# Security Champions Metrics

Milestone 9A adds deterministic security champion reference data in `data/reference/security_champions_reference.csv`.

Milestone 9F uses that reference data to generate `outputs/product_security/squad-security-scorecard.csv`.

The scorecard includes:

- squad
- security champion
- application count
- total findings
- open findings
- Critical/High findings
- overdue findings
- mean risk score
- percentage of findings with an owner
- verification completion rate

These metrics are useful for portfolio storytelling because they show that Product Security is not only scanner output. The model links vulnerabilities and design risks to squads, owners, champions, and remediation accountability.

Current limitations:

- all data is synthetic and offline
- no ticketing data is used
- no real sprint, deployment, or ownership system is connected
- verification completion depends only on the local sample finding fields
