# Product Security Risk Register

This register is generated from deterministic offline Product Security sample data. It is not connected to live scanners, cloud services, SaaS platforms, source control systems, or ticketing systems.

## Risk Register

| Priority | Risk | Severity | Finding | Application | Service | Squad | Source | Fingerprint |
| --- | ---: | --- | --- | --- | --- | --- | --- | --- |
| P0 | 100 | Critical | APPSEC-SAST-001 | customer-identity-portal | profile-service | identity-platform | semgrep | 4d2fae5bb252eddc23e41fde |
| P0 | 100 | Critical | APPSEC-IAC-001 | data-access-api | object-storage | data-access | checkov | 7fd167bf7eaf3a64559bcec5 |
| P0 | 100 | Critical | APPSEC-SECRET-001 | deployment-platform | release-service | platform-engineering | gitleaks | eb1738d556911dc46a57a580 |
| P0 | 96 | Critical | TM-001 | customer-identity-portal | profile-service | identity-platform | threat-model | 537ce6c7197dc3dc03c41ed8 |
| P1 | 87 | High | APPSEC-SCA-001 | data-access-api | query-service | data-access | pip-audit | 7dc7f61a0d908beb0de8afbb |
| P1 | 75 | High | APPSEC-API-001 | data-access-api | query-service | data-access | api-security-test | a67929be51328634fda55053 |
| P2 | 50 | Medium | APPSEC-SDR-001 | customer-identity-portal | frontend | identity-platform | secure-design-review | 494baa00eda35c9c2ad7e52f |
| P2 | 43 | Medium | APPSEC-CONTAINER-001 | deployment-platform | release-service | platform-engineering | trivy | 7e5d503a683b005780e9ea38 |
| P3 | 38 | Low | APPSEC-DAST-001 | customer-identity-portal | frontend | identity-platform | owasp-zap | ef425fa4754169594245d466 |

## Remediation Register

| Priority | SLA | Finding | Owner | Squad | Due Date | Guidance |
| --- | --- | --- | --- | --- | --- | --- |
| P0 | Due Soon | APPSEC-SAST-001 | identity-platform | identity-platform | 2026-07-14 | Add ownership checks before returning profile data. |
| P0 | Due Soon | APPSEC-IAC-001 | data-access | data-access | 2026-07-14 | Restrict storage policy principals and enforce private access. |
| P0 | Due Soon | APPSEC-SECRET-001 | platform-engineering | platform-engineering | 2026-07-14 | Remove fixture token pattern and rotate any affected test credential. |
| P0 | Due Soon | TM-001 | identity-tech-owner@example.invalid | identity-platform | 2026-07-14 | Object-level authorisation and automated regression tests |
| P1 | Within SLA | APPSEC-SCA-001 | data-access | data-access | 2026-07-25 | Upgrade examplelib to a fixed version. |
| P1 | Within SLA | APPSEC-API-001 | data-access | data-access | 2026-07-25 | Apply per-client rate limiting and monitoring. |
| P2 | Within SLA | APPSEC-SDR-001 | identity-tech-owner@example.invalid | identity-platform | 2026-08-25 | Document abuse cases and add validation checks before launch. |
| P2 | Within SLA | APPSEC-CONTAINER-001 | platform-engineering | platform-engineering | 2026-08-25 | Rebuild image from patched base image. |
| P3 | Within SLA | APPSEC-DAST-001 | identity-platform | identity-platform | 2026-10-09 | Add a content security policy appropriate for the frontend. |

## Control Coverage

| Control | OWASP Category | CWE | Policy | Finding Count | Status |
| --- | --- | --- | --- | ---: | --- |
| Source code must be scanned before release | A01:2021-Broken Access Control | CWE-639 | PSDLC-001 | 2 | Covered |
| Third-party dependencies must be assessed for known vulnerabilities | n/a | CWE-79 | PSDLC-002 | 2 | Covered |
| Cloud and infrastructure definitions must be reviewed before deployment | n/a | n/a | PSDLC-003 | 1 | Covered |
| Threat model and secure design risks must enter remediation tracking | n/a | n/a | PSDLC-004 | 2 | Covered |
