.PHONY: install test lint fmt plan setup seed app run demo typecheck cov audit check

install:
	pip install -e ".[dev,app]"

test:
	pytest

lint:
	ruff check .
	ruff format --check .

fmt:
	ruff format .
	ruff check --fix .

plan:
	python3 scripts/setup_notion.py --dry-run

setup:
	python3 scripts/setup_notion.py

seed:
	python3 scripts/setup_notion.py --seed

app:
	streamlit run app.py

run:
	python3 -m veille run

demo:
	VEILLE_OFFLINE=true VEILLE_STATE_DIR=.veille-demo streamlit run app.py

typecheck:
	mypy

cov:
	pytest --cov --cov-report=term

audit:
	pip-audit --skip-editable
	python3 -m veille verify-audit

check: lint typecheck cov
