# Setup Guide

## Prerequisites

- Python 3.11 or newer.
- Local shell environment.
- No cloud accounts or external API credentials are required.

## Install

```bash
python3 -m venv .venv
source .venv/bin/activate
python3 -m pip install --upgrade pip
python3 -m pip install -r requirements.txt
```

## Run Tests

```bash
python3 -m pytest
python3 -m ruff check .
```

## Run The Offline Pipeline

```bash
scripts/run_pipeline.sh
```

The pipeline reads local JSON files configured in `config/settings.yaml` and generates:

- `outputs/*.csv`
- `outputs/unified_findings.json`
- `reports/*.md`
- `data/local/security_control_plane.sqlite`

## Run The Dashboard

```bash
PYTHONPATH=src streamlit run dashboard/streamlit_app.py
```

If dashboard files are missing, run the pipeline first.

## Reset Local Runtime Artifacts

Generated outputs are ignored by Git. To refresh them, rerun:

```bash
scripts/run_pipeline.sh
```
