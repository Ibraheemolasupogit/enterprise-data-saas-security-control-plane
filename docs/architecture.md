# Architecture

Placeholder for the production architecture of the Enterprise Data & SaaS Security Control Plane.

The intended flow is:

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

