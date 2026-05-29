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
