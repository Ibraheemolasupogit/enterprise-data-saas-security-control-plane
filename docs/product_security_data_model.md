# Product Security Data Model

Milestone 9A introduces three standalone Pydantic models:

- `ProductSecurityFinding`
- `ProductSecurityException`
- `ThreatModelRisk`

These models are intentionally separate from `UnifiedFinding` for now. Future milestones can map product-security findings into the existing control plane while preserving the current SaaS, IAM, and data-platform behaviour.

Important field groups:

- Scanner/tool metadata
- Severity, priority, risk, and exploitability context
- Application, service, repository, branch, component, and package context
- Squad, security champion, technical owner, risk owner, and remediation owner
- Lifecycle, exception, verification, and closure evidence fields

## Fingerprinting And Prioritisation

Milestone 9C adds deterministic fingerprints derived from stable technical context such as vulnerability identifiers, package fields, code location, endpoint, resource, application, service, cloud provider, and environment.

The model is not mutated by default. Helper functions return copied findings with attached fingerprints, contextual risk scores, priorities, SLA days, or due dates.

Priority bands:

- `P0`: 90-100
- `P1`: 70-89
- `P2`: 40-69
- `P3`: 10-39
- `P4`: 0-9
