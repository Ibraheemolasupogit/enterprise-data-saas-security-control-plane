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

## Lifecycle And Exceptions

Milestone 9D uses the existing `lifecycle_status`, `verification_status`, `closure_evidence`, `exception_id`, `exception_expiry`, and `residual_risk` fields on `ProductSecurityFinding`.

`ProductSecurityException` records approval context for risk acceptance:

- exception identifier
- finding identifier
- business justification
- technical mitigation
- risk owner
- approver
- expiry date
- residual risk
- status

Only approved, non-expired exceptions can support risk acceptance.

## Threat Model Mapping

Milestone 9E keeps `ThreatModelRisk` as the design-review source model and maps it into `ProductSecurityFinding` when the risk needs to enter Product Security remediation.

Key source fields on `ThreatModelRisk`:

- `threat_id`
- `asset`
- `data_flow`
- `trust_boundary`
- `threat_category`
- `threat_scenario`
- `affected_component`
- `likelihood`
- `impact`
- `existing_controls`
- `required_controls`
- `residual_risk`
- `owner`
- `squad`
- `application`
- `service`
- `status`

The mapping preserves ownership and product context while converting design-language fields into remediation-language fields:

- required controls become remediation guidance
- owner becomes technical, risk, and remediation owner
- affected component becomes component
- asset becomes resource
- likelihood and impact determine normalised severity
- trust boundary can infer internet exposure
- residual risk is retained for exception and acceptance context

For coverage analysis, `required_controls` and `owner` may be absent. Missing values are intentional signals that a threat-model record is not yet remediation-ready.

## Final Packaging

The Product Security model remains separate from `UnifiedFinding` in the final packaged version. That separation keeps the original enterprise SaaS/IAM/data-platform control plane stable while allowing Product Security to model developer-centric context such as repository, branch, package, image, endpoint, CWE, OWASP category, security champion, verification state, exception state, and closure evidence.

Generated registers and dashboard views use serialised `ProductSecurityFinding` rows plus deterministic fingerprints. Source traceability is retained through `source_tool`, `source_reference`, `finding_id`, and `fingerprint`.
