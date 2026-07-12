# Product Security Policy Mapping

Product Security findings can later map to secure SDLC policy controls such as:

- Source code scanning before release.
- Dependency vulnerability assessment.
- Secret scanning and credential hygiene.
- Infrastructure-as-code security review.
- Container image vulnerability review.
- Threat modelling and secure design review.

Milestone 9A adds `config/product_security_policy_mapping.yaml` and `data/reference/product_security_policy_reference.csv` as offline policy mapping inputs.

Milestone 9F uses those files to generate `outputs/product_security/product-security-control-coverage.json`.

The coverage artifact includes:

- secure SDLC control title
- OWASP category values observed in matching findings
- CWE values observed in matching findings
- internal policy ID
- remediation playbook or framework reference
- finding count
- coverage status
- threat-model required-control coverage
- threat-model owner coverage

The current coverage status is deterministic and evidence-oriented. It shows whether local synthetic findings exist for a control area; it does not claim that a production control is fully implemented.

Final packaging adds evidence verification for the generated Product Security artifacts. The policy coverage artifact is included in `product-security-evidence-manifest.json` with a checksum and record count, making it suitable for a recruiter-facing evidence-pack demonstration while remaining clearly synthetic.
