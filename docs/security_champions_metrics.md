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

Milestone 9G adds reusable metric helpers in `src/security_control_plane/product_security/champions/metrics.py` and a Streamlit Product Security page that displays the squad scorecard.

The helper functions calculate:

- security champion coverage percentage
- findings by squad
- overdue findings by squad
- open Critical/High findings by squad
- owner assignment rate
- verification completion rate
- squads without named security champions
- repeated vulnerability categories

Squads can use these outputs to understand which services need remediation focus, which issues are overdue, where ownership is missing, and whether verification is keeping pace with vulnerability closure.

Current limitations:

- all data is synthetic and offline
- no ticketing data is used
- no real sprint, deployment, or ownership system is connected
- verification completion depends only on the local sample finding fields

Final packaging exposes the Security Champions metrics in three places:

- `outputs/product_security/squad-security-scorecard.csv`
- `reports/product_security/product_security_summary.md`
- the `Product Security` Streamlit dashboard page

This lets the portfolio show how security can be embedded into product squads without claiming a live organisational rollout.
