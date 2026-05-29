# Connector Strategy

No live connectors are implemented in the current MVP. The repository is intentionally offline to avoid unsafe handling of tenant data, credentials, or real security findings.

## Future Connector Boundary

Future connectors should:

- Implement source-specific API clients outside the normalisation layer.
- Return raw findings in predictable Python dictionaries.
- Never hard-code credentials.
- Use environment variables, secret managers, or managed identities in production.
- Include mocked integration tests before any live API use.
- Preserve source metadata for traceability.

## Candidate Future Sources

- SaaS posture platforms and admin APIs.
- Snowflake and data-platform metadata/security views.
- IAM and access review exports.
- Evidence repositories and ticketing systems.
- SIEM or data lake exports.

## Safety Rules

- Keep offline fixtures separate from connector code.
- Redact or synthesise all sample data.
- Add rate limiting and pagination handling before live use.
- Treat connector failures as recoverable pipeline events.
