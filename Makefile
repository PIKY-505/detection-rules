PY ?= python3

.PHONY: install validate coverage

install:
	$(PY) -m pip install -r requirements.txt

validate:
	$(PY) tools/validate_rules.py rules
	sigma check --fail-on-error --fail-on-issues rules

coverage:
	$(PY) tools/coverage.py rules docs/coverage.md
