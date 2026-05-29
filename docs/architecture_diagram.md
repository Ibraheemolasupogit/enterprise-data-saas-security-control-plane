# Architecture Diagram

```mermaid
flowchart TD
    A["SaaS findings<br/>local JSON"] --> D["Offline ingestion"]
    B["Snowflake findings<br/>local JSON"] --> D
    C["IAM findings<br/>local JSON"] --> D
    D --> E["Normalisation<br/>UnifiedFinding"]
    E --> F["Validation<br/>required fields, severity, status, risk score"]
    F --> G["Evidence, risk, and remediation enrichment"]
    G --> H["SQLite storage"]
    G --> I["CSV/JSON exports"]
    G --> J["Markdown reports<br/>executive, technical, remediation, evidence pack"]
    I --> K["Streamlit dashboard"]
    H --> L["Future historical analysis"]
```

The current MVP uses offline JSON inputs only. Future connectors should feed the same ingestion and normalisation boundary.
