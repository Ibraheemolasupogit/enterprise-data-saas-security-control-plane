# Product Security Domain

Milestone 9A adds an offline foundation for Product Security and DevSecOps findings. It does not integrate this domain into the main pipeline, reports, or dashboard yet.

The domain is intended to represent findings from:

- SAST
- Software composition analysis
- Secret scanning
- Infrastructure-as-code scanning
- Container scanning
- DAST
- API security testing
- Threat modelling
- Secure design reviews

All current data is deterministic synthetic sample data. No live tools or external APIs are called.

## Milestone 9B Adapter Layer

Milestone 9B adds offline source adapters and normalisation helpers for synthetic AppSec findings. The adapters convert local JSON records into `ProductSecurityFinding` objects only. They still do not integrate Product Security findings into the main pipeline, SQLite storage, reports, or dashboard.

## Milestone 9C Prioritisation Foundation

Milestone 9C adds deterministic fingerprinting, duplicate grouping, contextual risk scoring, priority assignment, and product-security SLA assignment for in-memory `ProductSecurityFinding` objects.

Scanner severity is useful but not enough by itself. The contextual scoring model also considers exposure, environment, data sensitivity, asset criticality, exploitability, privilege required, existing mitigations, finding age when an explicit evaluation date is supplied, and exception context.

This remains offline-only and is not yet integrated with SQLite, reports, dashboard pages, or generated product-security outputs.

## Milestone 9D Lifecycle And Exceptions

Milestone 9D adds in-memory lifecycle governance for Product Security findings. Findings can move through `detected`, `validated`, `triaged`, `assigned`, `in_remediation`, `risk_accepted`, `resolved`, `verified`, and `closed`.

Closure is deliberately controlled: a finding must be verified before it can be closed, and closure evidence is required. Risk acceptance is also controlled: only approved, non-expired exceptions with an approver, business justification, technical mitigation, expiry date, residual risk, and risk owner can move a finding into `risk_accepted`.

Expired exceptions can be listed deterministically using an explicit evaluation date. This milestone still does not write outputs, update SQLite, or change the dashboard.

## Milestone 9E Threat Models And Secure Design Reviews

Milestone 9E adds an offline threat-model integration layer for Product Security. It loads deterministic threat-model and secure design review JSON, validates records as `ThreatModelRisk`, maps design risks into `ProductSecurityFinding`, and surfaces missing owners or missing required controls.

This matters because mature Product Security programs should track more than scanner output. Design risks, abuse cases, missing controls, trust-boundary weaknesses, and residual risk need the same ownership, prioritisation, SLA, verification, and exception governance as implementation vulnerabilities.

The 9E implementation remains in-memory and offline. It does not change the main pipeline, SQLite storage, generated reports, Streamlit dashboard, or live connector strategy.

## Milestone 9F Deterministic Outputs And Evidence

Milestone 9F adds a standalone Product Security artifact pipeline at `src/security_control_plane/product_security/pipeline.py`.

The pipeline is additive. It does not replace the SaaS, IAM, and data-platform pipeline, and it does not change the existing dashboard or core reports. It loads configured offline Product Security inputs, maps scanner and design-review records into `ProductSecurityFinding`, applies fingerprinting, duplicate grouping, contextual risk, priority, and SLA assignment, then writes deterministic Product Security artifacts.

Generated outputs are written under `outputs/product_security/`:

- normalised Product Security findings in JSON and CSV
- risk register
- remediation register
- security exceptions
- threat-model risk register
- squad security scorecard
- overdue findings
- secure SDLC control coverage
- evidence manifest with checksums

Generated reports are written under `reports/product_security/`:

- `product_security_summary.md`
- `product_security_risk_register.md`

All artifacts are generated from synthetic offline data. No scanner, cloud, SaaS, GitHub, ticketing, or external API integration is used.
