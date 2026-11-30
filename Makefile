.PHONY: install demo serve frontend test lint

install:
	python3 -m venv .venv
	.venv/bin/pip install -e .
	.venv/bin/pip install pytest ruff mypy

demo:
	.venv/bin/patchbudget demo

serve:
	.venv/bin/patchbudget serve

frontend:
	cd frontend && npm install && npm run build

test:
	.venv/bin/python -m pytest -q
	.venv/bin/python evals/run_evals.py

lint:
	.venv/bin/ruff check src tests evals
	.venv/bin/ruff format --check src tests evals
	.venv/bin/mypy --strict src/patchbudget
