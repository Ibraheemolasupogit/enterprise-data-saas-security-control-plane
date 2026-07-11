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

