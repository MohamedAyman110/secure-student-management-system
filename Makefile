# Shortcuts for the common commands. `make help` lists them.
PY ?= python3

.PHONY: help install run reset test ci dast evidence clean

help:
	@echo "install   create .venv and install requirements"
	@echo "run       start the app on http://127.0.0.1:5000"
	@echo "reset     wipe and re-seed the database"
	@echo "test      run the pytest suite"
	@echo "ci        run the pipeline gate (tests + secret scan + static checks)"
	@echo "dast      run the authenticated DAST checks (needs the app on --https)"
	@echo "evidence  re-run the 48 test cases and rewrite docs/evidence/evidence_results.json"

install:
	$(PY) -m venv .venv
	.venv/bin/pip install -r requirements.txt

run:
	$(PY) run.py

reset:
	$(PY) run.py --reset

test:
	$(PY) -m pytest tests -q

ci:
	$(PY) scripts/ci.py

dast:
	$(PY) tests/qa_dast.py

evidence:
	$(PY) tests/qa_evidence.py

clean:
	rm -rf .pytest_cache instance storage
	find . -name __pycache__ -type d -prune -exec rm -rf {} +
