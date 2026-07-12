# Product Security Offline Summary

This report uses synthetic offline Product Security data only. No live scanner, cloud, SaaS, repository, ticketing, or external API integration is used. Outputs are deterministic and reproducible.

## Run Summary

- Total findings: 9
- Open findings: 9
- Critical/High findings: 6
- Overdue findings: 0
- Applications represented: 3
- Squads represented: 3

## Highest-Risk Application Findings

| Priority | Risk | Finding | Application | Squad | Source |
| --- | ---: | --- | --- | --- | --- |
| P0 | 100 | APPSEC-SAST-001 - User profile endpoint uses object identifier without ownership check | customer-identity-portal | identity-platform | semgrep |
| P0 | 100 | APPSEC-IAC-001 - Storage resource policy allows broad public access | data-access-api | data-access | checkov |
| P0 | 100 | APPSEC-SECRET-001 - Synthetic API token pattern committed to test fixture | deployment-platform | platform-engineering | gitleaks |
| P0 | 96 | TM-001 - Attacker attempts to access another user's profile by changing an object identifier. | customer-identity-portal | identity-platform | threat-model |
| P1 | 87 | APPSEC-SCA-001 - Vulnerable package version in application dependency tree | data-access-api | data-access | pip-audit |
| P1 | 75 | APPSEC-API-001 - API endpoint lacks rate limiting control | data-access-api | data-access | api-security-test |
| P2 | 50 | APPSEC-SDR-001 - Synthetic secure design review finding for release readiness. | customer-identity-portal | identity-platform | secure-design-review |
| P2 | 43 | APPSEC-CONTAINER-001 - Container image contains vulnerable operating system package | deployment-platform | platform-engineering | trivy |
| P3 | 38 | APPSEC-DAST-001 - Response missing content security policy header | customer-identity-portal | identity-platform | owasp-zap |

## Internet-Facing Critical And High Findings

| Finding | Severity | Application | Endpoint/Resource | Due Date |
| --- | --- | --- | --- | --- |
| APPSEC-SAST-001 | Critical | customer-identity-portal | api | 2026-07-14 |
| APPSEC-IAC-001 | Critical | data-access-api | module.storage.synthetic_bucket | 2026-07-14 |
| TM-001 | Critical | customer-identity-portal | customer-profile-data | 2026-07-14 |
| APPSEC-API-001 | High | data-access-api | https://api.example.invalid/query | 2026-07-25 |

## Overdue Remediation

| Finding | Priority | Owner | Squad | Due Date |
| --- | --- | --- | --- | --- |
| n/a | n/a | n/a | n/a | n/a |

## Expiring Exceptions

| Exception | Finding | Expiry | Residual Risk |
| --- | --- | --- | --- |
| n/a | n/a | n/a | n/a |

## Repeated Vulnerability Categories

| Category | Finding Count |
| --- | ---: |
| container_base_image_vulnerability | 1 |
| hardcoded_secret | 1 |
| insecure_direct_object_reference | 1 |
| missing_rate_limit | 1 |
| missing_security_header | 1 |
| public_storage_policy | 1 |
| secure_design_review_risk | 1 |
| threat_model_risk | 1 |
| vulnerable_dependency | 1 |

## Findings By Application

| Application | Finding Count |
| --- | ---: |
| customer-identity-portal | 4 |
| data-access-api | 3 |
| deployment-platform | 2 |

## Findings By Squad

| Squad | Finding Count |
| --- | ---: |
| identity-platform | 4 |
| data-access | 3 |
| platform-engineering | 2 |

## Findings By Source Tool

| Source Tool | Finding Count |
| --- | ---: |
| api-security-test | 1 |
| checkov | 1 |
| gitleaks | 1 |
| owasp-zap | 1 |
| pip-audit | 1 |
| secure-design-review | 1 |
| semgrep | 1 |
| threat-model | 1 |
| trivy | 1 |

## Findings By OWASP Category

| OWASP Category | Finding Count |
| --- | ---: |
| Unassigned | 7 |
| A01:2021-Broken Access Control | 1 |
| API4:2023-Unrestricted Resource Consumption | 1 |

## Findings By CWE

| CWE | Finding Count |
| --- | ---: |
| Unassigned | 7 |
| CWE-639 | 1 |
| CWE-79 | 1 |

## Threat-Model Risks Without Implemented Controls

| Threat ID | Application | Scenario | Owner |
| --- | --- | --- | --- |
| n/a | n/a | n/a | n/a |

## Findings Awaiting Verification

| Finding | Lifecycle | Verification Status | Squad |
| --- | --- | --- | --- |
| APPSEC-SAST-001 | detected | not_started | identity-platform |
| APPSEC-IAC-001 | triaged | not_started | data-access |
| APPSEC-SECRET-001 | assigned | not_started | platform-engineering |
| TM-001 | assigned | not_started | identity-platform |
| APPSEC-SCA-001 | validated | pending | data-access |
| APPSEC-API-001 | validated | pending | data-access |
| APPSEC-SDR-001 | assigned | not_started | identity-platform |
| APPSEC-CONTAINER-001 | detected | not_started | platform-engineering |
| APPSEC-DAST-001 | detected | not_started | identity-platform |

## Security Champion Coverage

| Squad | Champion | Applications | Findings |
| --- | --- | ---: | ---: |
| data-access | taylor.securitychampion@example.invalid | 1 | 3 |
| identity-platform | alex.securitychampion@example.invalid | 1 | 4 |
| platform-engineering | jordan.securitychampion@example.invalid | 1 | 2 |
