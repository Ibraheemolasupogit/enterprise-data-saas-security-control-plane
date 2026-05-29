# Portfolio Summary

## One-Line Summary

Offline enterprise security control plane that unifies SaaS, IAM, and data-platform findings into validated findings, SQLite storage, dashboards, remediation tracking, and audit-ready reports.

## Problem Solved

Security teams often manage posture, access, compliance, and remediation data across disconnected systems. This project demonstrates how to normalise those signals into one control model so risk, evidence, and remediation can be reviewed consistently.

## Technical Capabilities Demonstrated

- Python package design with clear module boundaries.
- Pydantic schema validation.
- Offline ingestion and normalisation.
- SQLAlchemy and SQLite persistence.
- Risk, evidence, and remediation enrichment logic.
- CSV, JSON, and markdown report generation.
- Jinja2 templating.
- Streamlit dashboarding.
- Pytest and Ruff verification.
- CLI/script-driven local workflow.

## Security Capabilities Demonstrated

- SaaS security posture modelling.
- Data-platform security finding normalisation.
- IAM governance and privileged access review concepts.
- Compliance evidence mapping.
- Remediation ownership and SLA tracking.
- Audit-friendly evidence pack generation.
- Safe offline sample-data handling.

## Interview Talking Points

- Why a unified finding schema matters across SaaS, IAM, and data platforms.
- How offline-first development avoids unsafe credential handling.
- How evidence completeness and remediation status help prioritise risk.
- How to extend the connector boundary safely.
- What would change for production: auth, RBAC, PostgreSQL, APIs, scheduling, monitoring, and secret management.

## CV Bullet Points

- Built an offline enterprise security control plane in Python to normalise SaaS, IAM, and data-platform findings into a unified risk and compliance model.
- Implemented validation, enrichment, SQLite persistence, CSV/JSON exports, markdown reports, and Streamlit dashboards for security posture and remediation tracking.
- Designed compliance and evidence outputs aligned to CIS, NIST, ISO-style, and financial-services control reporting needs.

## LinkedIn Project Summary

I built an offline Enterprise Data & SaaS Security Control Plane portfolio project that brings together SaaS posture, Snowflake/data-platform security, IAM governance, compliance evidence, remediation tracking, and dashboards. The MVP uses local sample data only, normalises findings into a shared schema, enriches them with evidence and SLA context, stores them in SQLite, and generates CSV/JSON outputs, markdown reports, and Streamlit views.
