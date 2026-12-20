# 🛡️ PatchBudget: fix the vulnerabilities your code actually reaches

[![CI](https://github.com/sharatchandrasai999-sketch/patch-budget/actions/workflows/ci.yml/badge.svg)](https://github.com/sharatchandrasai999-sketch/patch-budget/actions/workflows/ci.yml) ![Python](https://img.shields.io/badge/python-3.11%2B-blue) ![FastAPI](https://img.shields.io/badge/FastAPI-API-009688) ![React](https://img.shields.io/badge/React%20%2B%20TS-dashboard-61dafb) ![Live data](https://img.shields.io/badge/data-NVD%20%7C%20OSV-informational) ![License](https://img.shields.io/github/license/sharatchandrasai999-sketch/patch-budget)

**The scanner says 17 vulnerabilities. Which ones can an attacker actually reach, and what does the fix cost?**

PatchBudget scans a repo against the live NIST vulnerability feed, keeps only the vulnerabilities your code actually reaches, and drafts the fix with its cost. A CVE match alone is a candidate. The AST scan proves whether the vulnerable code is called. If it is not called, the finding is filtered out as a false positive, and the fix draft says so. On the sample repo it turns **17 candidates into 16 confirmed and 1 filtered** (a CRITICAL PyYAML CVE in a package that is imported but never called), at an estimated fix cost of **$0.000322**. Its 20-case eval set scores **100% (20/20)** with a **4/4 false-positive filter rate**, backed by **22 passing tests**.

| | |
|---|---|
| ▶️ **Run it** | `make install && make demo` (live NVD, no key, no server), or `make serve` for the dashboard |
| 💻 **Code** | this repo: `src/patchbudget/` (NVD, OSV, AST scan, cost, API) and `frontend/` (dashboard) |
| 📏 **Proof** | [docs/BENCHMARK.md](docs/BENCHMARK.md) and [docs/VERIFICATION.md](docs/VERIFICATION.md) |

![PatchBudget dashboard: scan of the sample Python repo, 17 candidates, 16 confirmed reachable, 1 filtered, fix cost $0.000322](docs/screenshots/dashboard.png)

*Screenshot: one live scan of `data/samples/sample-python-repo` on 2026-12-20.*

---

## The problem

Dependency scanners match package versions to CVE lists, so they report every vulnerable package, used or not. Teams drown in alerts and start ignoring them. The useful question is narrower: is the vulnerable package actually called from our code? PatchBudget answers that with an AST scan, then drafts the version bump and prices the fix.

| At a glance | |
|---|---|
| Inputs | `requirements.txt`, `pyproject.toml`, `package.json`, a local path or an `owner/repo` |
| Live data | OSV version ranges (primary), NVD severity, CVSS and CWE |
| Verdicts | `CONFIRMED_REACHABLE` or `FALSE_POSITIVE_FILTERED`, with the first patched version |
| Who decides | the reachability scan; nothing is applied and no pull request is opened without a token and an explicit flag |

## 30-second quickstart

```bash
git clone https://github.com/sharatchandrasai999-sketch/patch-budget.git
cd patch-budget
make install
make demo
```

That last command fetches a real CVE from NVD and scans the sample Python repo. No key needed, no server needed.

```text
Live CVE: CVE-2019-11324 severity HIGH CVSS 7.5 status Modified
Candidates: 17  Confirmed reachable: 16  Filtered: 1
Fix cost estimate: $0.000322 (openai/gpt-oss-120b, prices checked 2026-11-30)
```

To scan a repo yourself:

```bash
.venv/bin/patchbudget scan /path/to/your/repo
```

To run the dashboard:

```bash
make frontend
make serve
```

Then open http://127.0.0.1:8000, enter a local path or an owner/repo, and press Scan.

## How it works, in plain words

```mermaid
flowchart LR
    A[Repo manifests] --> B[OSV query<br/>osv.py]
    B --> C[NVD detail<br/>nvd.py]
    C --> D{Reachability<br/>reachability.py}
    D -- imported and called --> E[CONFIRMED_REACHABLE]
    D -- not called --> F[FALSE_POSITIVE_FILTERED]
    E --> G[Fix draft<br/>fixgen.py]
    G --> H[Cost<br/>cost.py]
```

| Step | What happens | File |
|---|---|---|
| 1. Find candidates | which CVEs affect this exact package version? | `osv.py` |
| 2. Enrich | severity, CVSS score, CWE and references from NVD | `nvd.py` |
| 3. Prove reach | is the package imported, and is any of its code called? Only a reached call is confirmed | `reachability.py` |
| 4. Draft the fix | bump to the first patched version, with a diff and a pull request body | `fixgen.py` |
| 5. Price it | token counts times the dated price table | `cost.py` |

The same flow as plain text:

```
Repo manifests (requirements.txt, pyproject.toml, package.json)
        |
        v
  OSV query (osv.py) - which CVEs affect this exact version?
        |
        v
  NVD detail (nvd.py) - severity, CVSS score, CWE, references
        |
        v
  Reachability (reachability.py) - is the package imported? Is any
  of its code called? Only a reached call is confirmed.
        |
        v
  Fix draft (fixgen.py) - bump to the first patched version, with
  a diff and a pull request body. Nothing is applied by itself.
        |
        v
  Cost (cost.py) - token counts times the dated price table
```

A CVE match alone never confirms a finding. The model never changes a verdict, and no pull request is opened without a token and an explicit flag. See docs/HOW_IT_WORKS.md for the step-by-step trace, with the file that does each step.

## Sample output: one real scan

Command: `patchbudget demo` (live NVD, 2026-11-30)

```text
Live CVE: CVE-2019-11324 severity HIGH CVSS 7.5 status Modified
SCAN-FA1855EB  target data/samples/sample-python-repo
Candidates: 17  Confirmed reachable: 16  Filtered: 1
CVE-2019-11324  urllib3 1.24.1  HIGH  CONFIRMED_REACHABLE  fix to 1.24.2
CVE-2020-14343  pyyaml 5.3.1  CRITICAL  FALSE_POSITIVE_FILTERED  fix to 5.4
Fix cost estimate: $0.000322 (openai/gpt-oss-120b, prices checked 2026-11-30)
```

The urllib3 CVE is confirmed because app.py calls `urllib3.PoolManager().request`. The PyYAML CVE is filtered because unused.py imports yaml but never calls it.

## What is in this repo

```text
src/patchbudget/    Python package: NVD, OSV, GitHub clients, AST scan, cost, fix drafts, API, CLI
frontend/           React + TypeScript dashboard (Vite), calls the real API
data/samples/       2 small synthetic repos, Python and JS, with reached and unreached deps
data/prices/        Dated LLM price table, checked 2026-11-30
evals/              20 cases and the runner that scores them
tests/              pytest tests for versions, reachability, NVD, cost, deps, store, API
docs/               How it works, API, benchmark, verification proof
research/           Verified NVD, GitHub, and OSV findings the build is based on
```

## Measured results

- Tests: 22 passed (pytest)
- Evals: 20 of 20 cases correct, 100.0% accuracy, false-positive filter rate 4/4 (100.0%)
- Lint and types: ruff clean, mypy strict clean
- Dashboard: `npm run build` passes, served by the API at http://127.0.0.1:8000

Full numbers and how they were measured are in docs/BENCHMARK.md. The proof log is in docs/VERIFICATION.md. No ROI number here is invented: the only rates stated are the ones measured on the eval set.

## Honest limits

- NVD analysis lags. A fresh CVE can arrive with no CVSS score and no CPE block, as CVE-2026-70193 did on 2026-11-30. PatchBudget reports UNKNOWN severity in that case and never invents one.
- CPE matching is lossy. OSV version ranges are the primary match, NVD CPE bounds are corroboration only.
- GitHub SBOM is async only. The sync endpoint is closed, so the client generates a report and fetches it by uuid.
- Prices change. The price table is dated 2026-11-30 and must be re-checked before relying on it.
- Without an NVD key the limit is 5 requests per 30 seconds, so large scans are slow. Set PATCHBUDGET_NVD_API_KEY for 50 per 30 seconds.
- This is a scan and draft tool, not a security guarantee. A human reviews every fix before it is merged.

## API

| Method | Path | What it does |
| --- | --- | --- |
| GET | /health | Liveness check |
| POST | /v1/scans | Scan a local path or a GitHub repo |
| GET | /v1/scans | List stored scans |
| GET | /v1/scans/{id} | One stored scan |
| GET | /v1/cves/{id} | Fetch one CVE live from NVD |
| GET | /v1/metrics | Counts across stored scans |

Full detail in docs/API.md.

## License

MIT. See LICENSE.
