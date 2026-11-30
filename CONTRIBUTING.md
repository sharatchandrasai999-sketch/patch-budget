# Contributing

## Setup

```bash
make install
.venv/bin/python -m pytest -q
.venv/bin/ruff check src tests evals
.venv/bin/mypy --strict src/patchbudget
```

## Rules

- Every new rule needs a test and, where it fits, an eval case.
- Never invent a CVE, a severity, or a price. Fetch it live or say it is unknown.
- Keep the deterministic checks free of model calls. The model only writes words.
- Plain language in docs and public copy, no em-dashes.
