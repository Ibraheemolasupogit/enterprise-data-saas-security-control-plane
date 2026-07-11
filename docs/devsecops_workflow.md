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
