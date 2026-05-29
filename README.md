# Enterprise Data & SaaS Security Control Plane

An enterprise-style security engineering portfolio project for unifying SaaS posture findings, data-platform security findings, identity and access governance signals, compliance evidence, and remediation tracking into one control plane.

This repository is intentionally starting with **Milestone 1 only**: a production-style project skeleton, offline sample data, configuration placeholders, documentation scaffolding, dashboard entry points, and test structure. Connectors and live integrations are planned but are not implemented yet.

## Problem

Enterprise security teams often receive configuration, access, and control findings from many disconnected places:

- SaaS platforms such as Salesforce, collaboration tools, and business applications
- Data platforms such as Snowflake and analytics environments
- Identity providers, privileged access workflows, and access review processes
- Compliance evidence repositories, spreadsheets, ticket queues, and audit exports

Each source may expose risk differently. One system may report excessive privileges, another may report weak logging, another may report missing evidence, and another may track overdue remediation. Without a unified model, teams struggle to answer basic security questions:

- Which systems have the highest control risk?
- Which findings affect regulated or sensitive data?
- Which risks map to CIS, NIST, ISO-style, or financial-services controls?
- Which remediation items are overdue or ownerless?
- Which evidence is audit-ready, incomplete, stale, or missing?

This project is designed to show how a Data Security Engineer can build a modular control plane that brings those signals together.

## Why A Unified Control Plane Matters

Fragmented SaaS, IAM, and data-platform findings create blind spots. A SaaS misconfiguration may be low severity on its own, but the risk changes if the same business unit also has excessive admin access, missing Snowflake monitoring, and weak evidence quality.

The control plane approach normalises findings into a shared schema, stores them in a local repository, maps them to controls, applies scoring logic, tracks remediation ownership, and produces stakeholder-ready outputs.

## Architecture

```text
SaaS Findings | Snowflake Findings | IAM Findings
        |
        v
Ingestion and Normalisation
        |
        v
SQLite Storage
        |
        v
Risk, Compliance, Evidence, and Remediation Engines
        |
        v
Reports, Dashboard, and Evidence Pack
```

Planned components:

- **Ingestion**: Reads offline JSON exports and, later, API connector outputs.
- **Connectors**: Future integration boundary for SaaS, Snowflake, Dataiku, Salesforce, IAM, and evidence systems.
- **Normalisation**: Converts source-specific findings into one unified finding schema.
- **Validation**: Checks required fields, severity values, owner data, evidence metadata, and control mappings.
- **Storage**: Provides a SQLite-backed local repository for findings, controls, evidence, and remediation records.
- **Compliance**: Maps findings to CIS, NIST, ISO-style, and financial-services control references.
- **Scoring**: Calculates risk, evidence quality, and remediation priority.
- **Remediation**: Tracks owners, due dates, SLA status, and closure metadata.
- **Reporting**: Produces dashboard-ready datasets, exports, summaries, and evidence packs.
- **Dashboard**: Streamlit interface for executive, compliance, domain, remediation, technical, and evidence views.

## Relationship To The Earlier Portfolio Repos

This capstone brings together concepts from four earlier security engineering projects:

- **SaaS Security Posture Monitor**: SaaS configuration and posture findings.
- **Snowflake Data Platform Security Monitor**: Data-platform controls, monitoring, and platform-specific risk.
- **Identity & Access Governance Automation**: Access reviews, privilege governance, and identity-centric risk.
- **Compliance Evidence & Security Reporting Dashboard**: Evidence readiness, control reporting, and stakeholder dashboards.

The goal is not to duplicate those projects. The goal is to show how their outputs can be unified into a broader enterprise control plane.

## MVP Scope

Milestone 1 includes:

- Repository structure and production-style project layout
- Documentation placeholders for architecture, data model, controls, scoring, compliance, remediation, evidence, connectors, roadmap, and limitations
- Configuration placeholders for source systems, controls, compliance mapping, risk scoring, and remediation SLAs
- Offline sample data for SaaS, Snowflake, IAM, unified findings, controls, owners, and category mappings
- Python package skeleton under `src/security_control_plane`
- Streamlit dashboard placeholders
- Test skeleton and fixtures
- Script placeholders
- GitHub Actions placeholders

Milestone 1 does **not** include live API integrations, real secrets, production databases, a full pipeline, or implemented engines.

## Planned Roadmap

1. **Milestone 1: Project Skeleton**
   Create the architecture, documentation, config, sample data, package layout, dashboard placeholders, tests, scripts, and CI placeholders.

2. **Milestone 2: Unified Finding Schema**
   Implement source-specific normalisers, validation rules, and schema tests for offline SaaS, Snowflake, and IAM findings.

3. **Milestone 3: SQLite Repository**
   Add storage models, migrations or schema creation, repository methods, and local query support.

4. **Milestone 4: Risk And Compliance Engines**
   Implement risk scoring, compliance mapping, evidence quality scoring, and remediation SLA calculations.

5. **Milestone 5: Reporting And Dashboard**
   Build Streamlit dashboard pages, CSV exports, evidence pack generation, and stakeholder summaries.

6. **Milestone 6: Connector Strategy**
   Add safe connector interfaces and mocked integration tests before any real external API work.

## Portfolio Value

This repository is designed to demonstrate security engineering skills relevant to enterprise data and SaaS security:

- Translating fragmented security signals into a coherent control model
- Designing modular Python packages for security automation
- Building offline-first pipelines that can later support API connectors
- Applying compliance and risk frameworks without hard-coding one vendor worldview
- Tracking remediation in a way that is useful for engineers, control owners, and auditors
- Producing dashboard and evidence outputs for non-technical stakeholders

## Future Usage

The project is not runnable end to end yet. Later milestones are expected to support workflows similar to:

```bash
python scripts/generate_sample_data.py
bash scripts/run_pipeline.sh
streamlit run dashboard/streamlit_app.py
pytest
```

For now, these commands are placeholders that document the intended operating model.

## Security Notes

- This milestone uses offline JSON and CSV sample data only.
- No real tenant IDs, usernames, credentials, tokens, or customer identifiers are included.
- External API integrations are intentionally out of scope for Milestone 1.

