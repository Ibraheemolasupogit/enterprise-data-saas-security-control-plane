# Sample Artifact Strategy

Runtime artifacts are generated into:

- `outputs/`
- `reports/`
- `data/local/`

These paths are ignored by Git so local pipeline runs do not accidentally commit generated files.

## Polished Samples

If polished portfolio examples are needed later, copy reviewed and sanitised files into:

- `outputs/sample/`
- `reports/sample/`

Only commit examples that contain synthetic data.

## Data Safety

Do not commit:

- Real organisation findings.
- Usernames, emails, tenant IDs, or account IDs.
- API tokens, secrets, session IDs, or credentials.
- Screenshots containing customer or internal data.

The current repository is designed around offline sample data so it can be reviewed safely.

## Product Security Artifacts

Milestone 9F adds a standalone Product Security artifact path:

- `outputs/product_security/`
- `reports/product_security/`

These directories are also ignored by Git through the existing `outputs/*` and `reports/*` rules.

Generated Product Security artifacts include deterministic JSON/CSV registers, markdown reports, and an evidence manifest with checksums. They are useful during local review, demos, and screenshot capture, but should not be committed directly unless a curated synthetic sample is copied into `outputs/sample/` or `reports/sample/`.

Before publishing sample artifacts, review them for:

- synthetic-only application names
- no real repository names
- no real owners or employee identities
- no secrets or token-like values
- no customer, tenant, account, or environment identifiers

## Curated Product Security Samples

Milestone 9H adds curated synthetic examples under:

- `outputs/sample/product_security/`
- `reports/sample/product_security/`

Runtime files under `outputs/product_security/` and `reports/product_security/` remain ignored. The sample folders are deliberately unignored so a reviewed, safe subset of deterministic Product Security outputs can be committed for portfolio review.

Refresh the samples only after running:

```bash
make product-security
make verify-product-security-evidence
```
