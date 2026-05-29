# Limitations

This project is an offline portfolio MVP, not a production security platform.

## Current Limits

- No live external API calls.
- No real Microsoft Graph, Snowflake, Salesforce, Dataiku, GitHub, or SaaS connectors.
- No production authentication, RBAC, tenancy, or audit logging.
- No real organisation data.
- SQLite is local-only persistence.
- Risk scoring is intentionally simple.
- Streamlit dashboard reads generated CSV files, not a live API.

## Security Boundaries

- Do not commit real credentials, tenant IDs, usernames, or customer data.
- Keep runtime outputs and reports ignored unless a file is deliberately sanitised and copied to a sample folder.
- Treat all current data as synthetic portfolio data.

## Production Gaps

A production version would need secure secret management, connector hardening, scheduling, monitoring, access control, data retention policy, deployment automation, and operational runbooks.
