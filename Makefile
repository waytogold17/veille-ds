.PHONY: install test lint fmt plan setup seed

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
	python scripts/setup_notion.py --dry-run

setup:
	python scripts/setup_notion.py

seed:
	python scripts/setup_notion.py --seed
