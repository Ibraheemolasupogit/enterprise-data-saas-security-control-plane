# Product Security Architecture Diagrams

These diagrams describe the offline Product Security augmentation. The Product Security domain is additive to the original SaaS, IAM, and data-platform control plane.

## Ingestion And Normalisation

```mermaid
flowchart TD
    SAST["SAST JSON"] --> Router["Offline Source Router"]
    SCA["SCA JSON"] --> Router
    Secrets["Secret Scan JSON"] --> Router
    IaC["IaC JSON"] --> Router
    Container["Container JSON"] --> Router
    DAST["DAST JSON"] --> Router
    API["API Security JSON"] --> Router
    Threat["Threat Model JSON"] --> ThreatIngest["ThreatModelRisk Ingestion"]
    Design["Secure Design Review JSON"] --> ThreatIngest
    Router --> PSF["ProductSecurityFinding"]
    ThreatIngest --> Mapper["Threat Model Mapper"]
    Mapper --> PSF
```

## Contextual Risk Enrichment

```mermaid
flowchart LR
    PSF["ProductSecurityFinding"] --> FP["Deterministic Fingerprint"]
    FP --> Dedup["Duplicate Grouping"]
    Dedup --> Context["Contextual Risk Scoring"]
    Context --> Priority["Priority P0-P4"]
    Priority --> SLA["Product Security SLA"]
    SLA --> Registers["Risk And Remediation Registers"]
```

## Vulnerability Lifecycle

```mermaid
stateDiagram-v2
    [*] --> detected
    detected --> validated
    validated --> triaged
    triaged --> assigned
    assigned --> in_remediation
    in_remediation --> resolved
    resolved --> verified: verification evidence
    verified --> closed: closure evidence
    triaged --> risk_accepted: approved exception
    assigned --> risk_accepted: approved exception
    risk_accepted --> [*]
    closed --> [*]
```

## Exception Workflow

```mermaid
flowchart TD
    Finding["Product Security Finding"] --> Request["Exception Request"]
    Request --> Validate["Validate Business Justification, Mitigation, Owner, Approver, Expiry"]
    Validate --> Approved{"Approved And Not Expired?"}
    Approved -->|Yes| Accepted["Finding Can Move To risk_accepted"]
    Approved -->|No| Rejected["Finding Remains In Remediation Workflow"]
```

## Threat-Model Integration

```mermaid
flowchart TD
    TM["ThreatModelRisk"] --> Controls{"Required Controls Present?"}
    TM --> Owner{"Owner Present?"}
    Controls --> Coverage["Threat-Model Coverage Metrics"]
    Owner --> Coverage
    TM --> Map["Map To ProductSecurityFinding"]
    Map --> Remediation["Developer-Owned Remediation"]
    Remediation --> Verification["Verification And Closure Evidence"]
```

## Squad Ownership And Security Champions

```mermaid
flowchart LR
    Findings["Product Security Findings"] --> Squad["Squad Ownership Summary"]
    Champions["Security Champions Reference"] --> Squad
    Squad --> Scorecard["Squad Security Scorecard"]
    Scorecard --> Dashboard["Product Security Dashboard"]
    Scorecard --> Reports["Markdown Reports"]
```
