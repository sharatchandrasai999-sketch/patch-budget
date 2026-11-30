# Verification

Every number here comes from a command run on 2026-11-30 in this repo. Nothing is estimated.

## Tests

Command:

```bash
.venv/bin/python -m pytest -q
```

Result:

```text
22 passed in 1.30s
```

Coverage: version matching, reachability, NVD parsing, OSV parsing, cost math, manifest parsing, store, API, scan deduplication.

## Lint and types

Commands:

```bash
.venv/bin/ruff check src tests evals
.venv/bin/ruff format --check src tests evals
.venv/bin/mypy --strict src/patchbudget
```

Results:

```text
All checks passed!
22 files already formatted
Success: no issues found in 16 source files
```

## Evals

Command:

```bash
.venv/bin/python evals/run_evals.py
```

Result:

```text
cases: 20
correct: 20
accuracy: 100.0%
false-positive filter rate: 4/4 (100.0%)
```

## Demo, live

Command:

```bash
.venv/bin/patchbudget demo
```

Result, live against NVD and OSV on 2026-11-30:

```text
Live CVE: CVE-2019-11324 severity HIGH CVSS 7.5 status Modified
Candidates: 17  Confirmed reachable: 16  Filtered: 1
Fix cost estimate: $0.000322 (openai/gpt-oss-120b, prices checked 2026-11-30)
```

## API and dashboard

Commands run: started `patchbudget serve --port 8125`, then curled the endpoints, then stopped the server.

Results:

- `GET /health` returned `{"status": "ok", "service": "patchbudget", "version": "0.1.0"}`
- `GET /` (dashboard) returned HTTP 200
- `GET /v1/metrics` returned `{"total_scans": 0, "confirmed": 0, "filtered": 0}`
- `GET /v1/cves/CVE-2019-11324` returned the live NVD record, severity HIGH, CVSS 7.5

## Frontend build

Command:

```bash
cd frontend && npm run build
```

Result:

```text
vite v5.4.21 building for production...
30 modules transformed.
dist/index.html                  0.25 kB
dist/assets/index-Cl0DZfnH.js  145.71 kB
built in 1.21s
```

## What was not verified

- No pull request was opened on GitHub. That path needs a token and an explicit flag, and was not run.
- The GitHub SBOM async flow was not run end to end against a live repo. The client code follows the documented generate then fetch flow.
- The Groq LLM path is not used for fix drafting. Fix drafts are templates, and the cost estimate prices the LLM work of writing and reviewing them.
