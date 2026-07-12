# Threat Model Integration

Milestone 9E adds an offline bridge between threat-model / secure design review risks and the Product Security remediation workflow.

Threat modelling and secure design review findings are different from scanner findings. They often describe design weaknesses, abuse cases, trust-boundary issues, missing controls, and residual risk before exploitable code exists. This project treats those records as first-class Product Security inputs so design risks can be owned, prioritised, tracked, verified, and closed through the same lifecycle as SAST, SCA, secrets, IaC, container, DAST, and API security findings.

## Offline Inputs

The current implementation supports deterministic local JSON only:

- `data/input/threat_model_findings.json`
- `data/input/secure_design_review_findings.json`

No modelling tool, ticketing system, repository, scanner, or external API is called.

## Ingestion Behaviour

`src/security_control_plane/product_security/threat_model/ingestion.py` loads local JSON payloads shaped as either a list or a dictionary containing one of:

- `risks`
- `threats`
- `findings`
- `design_risks`

Records that already match `ThreatModelRisk` are preserved. Secure design review records are normalised into the same `ThreatModelRisk` model by mapping fields such as finding ID, application, component, description, severity, remediation guidance, owner, squad, and lifecycle status.

## Mapping Behaviour

`src/security_control_plane/product_security/threat_model/mapper.py` maps each `ThreatModelRisk` into `ProductSecurityFinding`.

Important mappings:

- `threat_id` becomes `finding_id`
- `threat_scenario` becomes the finding title and description context
- likelihood and impact determine severity
- trust boundary can infer internet exposure
- impact influences asset criticality
- asset naming can infer data sensitivity
- owner is preserved as technical, risk, and remediation owner
- squad, application, service, component, and asset are preserved
- required controls become remediation guidance
- residual risk is preserved
- source references use deterministic offline URIs

Mapped risks can then use the existing in-memory Product Security helpers for contextual risk scoring, priority assignment, SLA calculation, lifecycle transitions, verification, and exception governance.

## Coverage Analysis

`src/security_control_plane/product_security/threat_model/coverage.py` provides deterministic coverage helpers for design-risk governance:

- risks without required controls
- risks without owners
- required-control coverage percentage
- owner coverage percentage
- open residual-risk count
- status and threat-category summaries

These helpers make it possible to surface weak threat-model records before integrating them into future reports or dashboards.

## Current Boundary

Milestone 9E does not integrate Product Security design risks into the main control-plane pipeline, SQLite storage, dashboard pages, generated reports, or security champions metrics. The implementation is intentionally offline and in-memory so the Product Security domain can mature without changing the existing enterprise SaaS/IAM/data-platform MVP.

## Milestone 9F Outputs

Milestone 9F uses the threat-model ingestion and mapping layer in the standalone Product Security artifact pipeline.

Design risks now appear in:

- `outputs/product_security/threat-model-risk-register.json`
- `outputs/product_security/normalised-product-security-findings.json`
- `outputs/product_security/product-security-risk-register.json`
- `outputs/product_security/product-security-control-coverage.json`
- `reports/product_security/product_security_summary.md`
- `reports/product_security/product_security_risk_register.md`

The threat-model register preserves design-review fields such as asset, data flow, trust boundary, threat category, scenario, affected component, likelihood, impact, required controls, residual risk, owner, squad, application, service, and status. It also includes the mapped Product Security finding ID for traceability.

Threat-model coverage is included in the control coverage artifact so missing required controls and missing ownership can be treated as Product Security governance gaps.

In the final packaged workflow, threat-model and secure design review outputs are visible in the Product Security dashboard, markdown reports, curated samples, and evidence manifest. This demonstrates follow-through from design risk identification to remediation ownership and verification without connecting to a live threat-modelling platform.
