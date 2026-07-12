PYTHON ?= python3
PYTHONPATH := $(CURDIR)/src$(if $(PYTHONPATH),:$(PYTHONPATH))

.PHONY: quality test lint run dashboard-check product-security product-security-ci verify-product-security-evidence compile

quality: test lint compile

test:
	PYTHONPATH="$(PYTHONPATH)" $(PYTHON) -m pytest

lint:
	PYTHONPATH="$(PYTHONPATH)" $(PYTHON) -m ruff check .

compile:
	PYTHONPATH="$(PYTHONPATH)" $(PYTHON) -m compileall -q src dashboard scripts

run:
	bash scripts/run_pipeline.sh

dashboard-check:
	PYTHONPATH="$(PYTHONPATH)" $(PYTHON) -m py_compile dashboard/streamlit_app.py dashboard/product_security_helpers.py dashboard/pages/7_Product_Security.py

product-security:
	bash scripts/run_product_security_pipeline.sh

verify-product-security-evidence:
	PYTHONPATH="$(PYTHONPATH)" $(PYTHON) scripts/verify_product_security_evidence.py

product-security-ci: product-security verify-product-security-evidence
	PYTHONPATH="$(PYTHONPATH)" $(PYTHON) -m pytest tests/test_product_security_outputs.py tests/test_product_security_manifest.py tests/test_product_security_report_generation.py tests/test_product_security_dashboard_helpers.py tests/test_security_champions_metrics.py
	PYTHONPATH="$(PYTHONPATH)" $(PYTHON) -m pytest
	PYTHONPATH="$(PYTHONPATH)" $(PYTHON) -m ruff check .
	PYTHONPATH="$(PYTHONPATH)" $(PYTHON) -m py_compile dashboard/pages/7_Product_Security.py dashboard/product_security_helpers.py src/security_control_plane/product_security/pipeline.py src/security_control_plane/product_security/champions/metrics.py scripts/verify_product_security_evidence.py
