# Enterprise Data & SaaS Security Control Plane

Offline portfolio MVP for an enterprise-style security control plane that unifies SaaS posture findings, data-platform findings, IAM governance findings, compliance evidence, remediation tracking, reports, and dashboard views.

This is a capstone security engineering project. It is designed to look and feel like the first production-quality slice of a larger platform, while staying honest about scope: all data is local sample data, all integrations are offline, and no real tenant, customer, credential, or production system is connected.

## What Problem It Solves

Enterprise security teams rarely get one clean view of control risk. SaaS platforms, data warehouses, IAM systems, evidence repositories, and remediation trackers often produce separate exports with different schemas and ownership models.

That fragmentation makes it hard to answer practical security questions:

- Which control gaps matter most across SaaS, IAM, and data platforms?
- Which findings are open, ownerless, overdue, or weakly evidenced?
- Which risks map to CIS, NIST, ISO-style, or financial-services control themes?
- Which business or platform domains carry the highest concentration of risk?
- Which outputs can security leaders, auditors, engineers, and control owners all use?

This project models a unified control plane for those questions.

## Why A Unified Control Plane Matters

A SaaS misconfiguration, a Snowflake monitoring gap, and an incomplete privileged access review may look unrelated in separate tools. In a unified model, they become comparable control findings with common fields for severity, risk, ownership, evidence quality, compliance mapping, and remediation status.

The result is a security engineering workflow that can support:

- Executive risk summaries
- Technical findings analysis
- Remediation prioritisation
- Compliance evidence packs
- Dashboard-ready exports
- Future connector-based ingestion

## Architecture

```text
SaaS Findings + Snowflake Findings + IAM Findings
        |
        v
Offline Ingestion
        |
        v
Normalisation + Validation
        |
        v
Evidence, Risk, and Remediation Enrichment
        |
        v
SQLite Storage
        |
        v
CSV/JSON Exports + Markdown Reports + Streamlit Dashboard
```

See [docs/architecture.md](docs/architecture.md) and [docs/architecture_diagram.md](docs/architecture_diagram.md) for more detail.

## Offline MVP Workflow

The MVP runs entirely from local files:

1. Read configured offline JSON inputs from `config/settings.yaml`.
2. Route SaaS, Snowflake, and IAM sample findings.
3. Normalise raw findings into the `UnifiedFinding` model.
4. Validate required fields, severity, status, and risk score constraints.
5. Enrich findings with evidence completeness and SLA status.
6. Save enriched findings to local SQLite.
7. Export JSON and CSV datasets.
8. Generate markdown reports and evidence packs.
9. Read generated CSV outputs in the Streamlit dashboard.

## Relationship To Security Domains

- **SaaS security posture monitoring**: Models configuration and administrative access findings from SaaS platforms.
- **Snowflake/data-platform security**: Represents data-platform monitoring, access, and control findings.
- **IAM governance**: Captures privileged access review, ownership, and identity-control evidence gaps.
- **Compliance evidence**: Tracks evidence completeness, control mappings, and audit-facing outputs.
- **Remediation tracking**: Assigns owners, SLA status, due dates, and recommendations.
- **Dashboards**: Provides executive, technical, compliance, remediation, and evidence quality views.

## Install

```bash
python3 -m venv .venv
source .venv/bin/activate
python3 -m pip install --upgrade pip
python3 -m pip install -r requirements.txt
```

For local module imports without installing the package:

```bash
export PYTHONPATH=src
```

## Run Tests

```bash
python3 -m pytest
python3 -m ruff check .
```

Or use the Makefile:

```bash
make quality
```

## Run The Offline Pipeline

```bash
scripts/run_pipeline.sh
```

This creates local runtime artifacts in `outputs/`, `reports/`, and `data/local/`.

## Run The Dashboard

Run the pipeline first, then launch Streamlit:

```bash
PYTHONPATH=src streamlit run dashboard/streamlit_app.py
```

The dashboard reads generated CSV files from `outputs/`.

## Product Security And DevSecOps Augmentation

The Product Security domain is an additive extension to the original SaaS/IAM/data-platform control plane. It demonstrates shift-left security engineering, CI/CD security control ingestion, developer-owned remediation, threat-model follow-up, exception governance, and Security Champions enablement.

Supported offline Product Security inputs include:

- SAST findings
- software composition analysis findings
- secret scanning findings
- infrastructure-as-code findings
- container findings
- DAST findings
- API security findings
- threat-model risks
- secure design review risks

These inputs normalise into a dedicated `ProductSecurityFinding` model. The model keeps scanner context, application/service/repository metadata, OWASP/CWE fields, ownership fields, lifecycle status, verification state, exception context, and source traceability.

The Product Security pipeline applies deterministic fingerprints, duplicate grouping, contextual risk scoring, priority assignment, SLA dates, threat-model mapping, squad ownership summaries, control coverage, markdown reporting, and an evidence manifest with checksums.

Run the standalone Product Security path:

```bash
make product-security
make verify-product-security-evidence
make product-security-ci
```

Or call the CLI directly:

```bash
PYTHONPATH=src python3 -m security_control_plane.cli product-security
```

The Product Security dashboard page reads generated files under `outputs/product_security/`. Launch the dashboard after running both pipelines:

```bash
PYTHONPATH=src streamlit run dashboard/streamlit_app.py
```

Product Security runtime outputs remain ignored. Curated synthetic examples live under:

- `outputs/sample/product_security/`
- `reports/sample/product_security/`

Limitations remain intentional: all Product Security data is synthetic and offline, no live scanners are required, no ticketing workflow is connected, and this is not a production deployment.

## Generated Outputs

Pipeline outputs:

- `outputs/unified_findings.json`
- `outputs/unified_findings.csv`
- `outputs/risk_score_summary.csv`
- `outputs/control_mapping_summary.csv`
- `outputs/remediation_tracker.csv`

Markdown reports:

- `reports/executive_summary.md`
- `reports/technical_report.md`
- `reports/remediation_plan.md`
- `reports/compliance_evidence_pack.md`

Local database:

- `data/local/security_control_plane.sqlite`

Product Security outputs:

- `outputs/product_security/normalised-product-security-findings.json`
- `outputs/product_security/normalised-product-security-findings.csv`
- `outputs/product_security/product-security-risk-register.json`
- `outputs/product_security/product-security-remediation-register.csv`
- `outputs/product_security/security-exceptions.json`
- `outputs/product_security/threat-model-risk-register.json`
- `outputs/product_security/squad-security-scorecard.csv`
- `outputs/product_security/product-security-control-coverage.json`
- `outputs/product_security/product-security-evidence-manifest.json`

Product Security reports:

- `reports/product_security/product_security_summary.md`
- `reports/product_security/product_security_risk_register.md`

Generated runtime files are intentionally ignored by Git. See [docs/sample_artifacts.md](docs/sample_artifacts.md).

## Project Limitations

This is an offline portfolio MVP, not a production deployment.

- No live API connectors are implemented.
- No real Microsoft Graph, Snowflake, Salesforce, Dataiku, GitHub, or SaaS API calls are made.
- No real Product Security scanners, repositories, CI/CD systems, or ticketing systems are connected.
- No real organisation data, tenant IDs, user data, tokens, or credentials are included.
- SQLite is used for local persistence, not production-scale storage.
- Risk scoring is intentionally simple and explainable.
- Authentication, RBAC, background scheduling, and production deployment are out of scope.

## Roadmap

- **Phase 1: Offline MVP completed**: schema, ingestion, validation, enrichment, SQLite, exports, reports, dashboard.
- **Phase 2: Historical storage and trend analysis**: scan history, deltas, trend charts, ageing views.
- **Phase 3: Direct connectors**: carefully scoped API integrations with mocked tests first.
- **Phase 4: FastAPI/PostgreSQL/Docker**: service API, production-style database, containerised deployment.
- **Phase 5: SIEM/Power BI/Azure export**: stakeholder and operations integrations.
- **Phase 6: Advanced analytics**: exposure-chain analysis, control correlation, prioritisation models.

## Portfolio And Interview Talking Points

This project demonstrates:

- Security data modelling across SaaS, IAM, and data-platform domains.
- Offline-first engineering that avoids unsafe credential or tenant handling.
- Python package structure, Pydantic validation, SQLAlchemy storage, Typer CLI, Jinja2 reporting, and Streamlit dashboards.
- Compliance-aware reporting mapped to CIS, NIST, ISO-style, and financial-services language.
- Remediation logic that bridges engineering workflows and stakeholder reporting.
- Product Security and DevSecOps modelling across scanners, threat models, secure design reviews, exceptions, and Security Champions.
- Practical judgement: the MVP is useful without pretending to be a finished enterprise platform.

Strong interview framing:

> "I built an offline security control plane that normalises SaaS, IAM, and data-platform findings into one schema, enriches them with evidence and remediation context, stores them locally, and produces dashboard and audit-ready outputs. The design is intentionally connector-ready, but the portfolio version avoids live APIs and real secrets."
