# Product Security Domain

Milestone 9A adds an offline foundation for Product Security and DevSecOps findings. It does not integrate this domain into the main pipeline, reports, or dashboard yet.

The domain is intended to represent findings from:

- SAST
- Software composition analysis
- Secret scanning
- Infrastructure-as-code scanning
- Container scanning
- DAST
- API security testing
- Threat modelling
- Secure design reviews

All current data is deterministic synthetic sample data. No live tools or external APIs are called.

## Milestone 9B Adapter Layer

Milestone 9B adds offline source adapters and normalisation helpers for synthetic AppSec findings. The adapters convert local JSON records into `ProductSecurityFinding` objects only. They still do not integrate Product Security findings into the main pipeline, SQLite storage, reports, or dashboard.
