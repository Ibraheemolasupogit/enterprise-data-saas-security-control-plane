# DevSecOps Workflow

The future Product Security workflow is expected to support:

```text
Application security tool or pipeline
  -> raw security finding
  -> schema validation
  -> normalisation
  -> deduplication
  -> contextual risk enrichment
  -> prioritisation
  -> squad ownership
  -> remediation SLA
  -> exception handling
  -> verification
  -> closure evidence
  -> reporting
```

Milestone 9A only adds schema, configuration, deterministic sample data, and documentation skeletons. It does not run scanners, connect to CI/CD systems, or modify the current pipeline.

Milestone 9B adds offline adapters for local synthetic scanner records and a normalisation router for Product Security sources. It still does not execute scanners, call external APIs, deduplicate findings, calculate contextual risk, or write product-security outputs.

Milestone 9C adds deterministic deduplication and contextual prioritisation for validated `ProductSecurityFinding` objects. Duplicate grouping preserves contributing source tools and chooses a deterministic primary finding. Contextual risk scoring makes risk decisions explainable by combining scanner severity with product context instead of relying on scanner severity alone.

Milestone 9D adds lifecycle and exception governance. A finding cannot jump from detection straight to closure, resolved findings require verification evidence before verification, verified findings require closure evidence before closure, and risk acceptance requires a valid approved exception. Failed verification can reopen findings back to `assigned` or `in_remediation`.

Milestone 9E adds threat-model and secure design review integration into the in-memory Product Security workflow. Design risks are loaded from offline JSON, represented as `ThreatModelRisk`, mapped into `ProductSecurityFinding`, and then can use the same contextual risk, priority, SLA, lifecycle, verification, and exception helpers as scanner findings.

The shift-left workflow now supports both implementation findings and design findings:

```text
Threat model or secure design review
  -> design risk record
  -> ThreatModelRisk validation
  -> ProductSecurityFinding mapping
  -> required controls as remediation guidance
  -> owner and squad preservation
  -> contextual risk and priority
  -> remediation SLA
  -> verification and closure evidence
```

Coverage helpers also identify design risks with missing required controls or missing owners. This keeps design review output actionable instead of leaving it as untracked narrative documentation.

Milestone 9F adds an offline artifact generation path:

```text
Configured offline Product Security inputs
  -> scanner adapters and threat-model/design-review ingestion
  -> ProductSecurityFinding records
  -> deterministic fingerprints and duplicate groups
  -> contextual risk, priority, and SLA assignment
  -> risk, remediation, exception, threat-model, squad, and coverage registers
  -> CSV/JSON outputs
  -> Markdown reports
  -> evidence manifest with checksums
```

The script runner is:

```bash
scripts/run_product_security_pipeline.sh
```

This path is standalone. It does not call real scanners, does not connect to CI/CD, does not open tickets, and does not change the main enterprise SaaS/IAM/data-platform pipeline.

Milestone 9G adds dashboard visibility for the offline Product Security workflow:

```text
Product Security artifacts in outputs/product_security/
  -> Product Security dashboard page
  -> executive KPIs
  -> squad and Security Champions metrics
  -> source tool and vulnerability category views
  -> threat-model governance views
  -> remediation and verification views
  -> control coverage and evidence manifest review
```

This gives the portfolio a product-embedded security operating model: findings are not only technical defects, they are tied to squads, champions, owners, verification status, remediation timelines, and secure SDLC controls.

Milestone 9H adds the final local operating commands:

```bash
make product-security
make verify-product-security-evidence
make product-security-ci
python3 -m security_control_plane.cli product-security
```

These commands make the offline DevSecOps workflow repeatable in local development and CI without introducing live scanners or external integrations.
