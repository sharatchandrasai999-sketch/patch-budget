# How it works

This traces one CVE from the NVD feed to a fix draft, naming the file that does each step.

## One CVE, end to end

Take CVE-2019-11324, urllib3 before 1.24.2.

1. **Parse the repo**: `src/patchbudget/deps.py` reads `data/samples/sample-python-repo/requirements.txt` and finds `urllib3==1.24.1`, `requests==2.31.0`, `pyyaml==5.3.1`.
2. **Query OSV**: `src/patchbudget/osv.py` posts to `https://api.osv.dev/v1/query` for urllib3 1.24.1. OSV returns the records affecting that version, with their vulnerable ranges and first patched versions. This is the primary match, because OSV ranges are reliable for Python.
3. **Get NVD detail**: `src/patchbudget/nvd.py` fetches `CVE-2019-11324` from `https://services.nvd.nist.gov/rest/json/cves/2.0?cveId=CVE-2019-11324`. The record gives severity HIGH, CVSS 3.0 score 7.5, CWE-295, and the summary. If the record had no CVSS block, the severity would stay UNKNOWN.
4. **Check GitHub advisories**: `src/patchbudget/github.py` calls `GET /advisories?cve_id=CVE-2019-11324`. The advisory corroborates the vulnerable range and the first patched version.
5. **Check reachability**: `src/patchbudget/reachability.py` parses `app.py` with the stdlib `ast` module. It finds `import urllib3` and a call to `urllib3.PoolManager().request`, so the finding is CONFIRMED_REACHABLE. In `unused.py` it finds `import yaml` with no call, so the PyYAML CVE is FALSE_POSITIVE_FILTERED.
6. **Draft the fix**: `src/patchbudget/fixgen.py` builds a unified diff bumping urllib3 to 1.24.2 and a pull request body with the CVE, severity, reachability evidence, and test plan. Nothing is applied and no pull request is opened.
7. **Price the work**: `src/patchbudget/cost.py` counts the tokens in the fix drafts and multiplies by the dated price table in `data/prices/prices.json` (checked 2026-11-30).
8. **Store it**: `src/patchbudget/store.py` saves the scan and its findings in SQLite at `data/patchbudget.db`.
9. **Serve it**: `src/patchbudget/api.py` exposes the scan at `POST /v1/scans` and the dashboard in `frontend/src/App.tsx` shows the findings table, the reachability badges, and the fix diff.

## Running it on your laptop

PowerShell:

```powershell
git clone https://github.com/sharatchandrasai999-sketch/patch-budget.git
cd patch-budget
python -m venv .venv
.venv\Scripts\Activate.ps1
pip install -e .
patchbudget demo
```

Bash:

```bash
make install
make demo
make serve
```

## Opening a pull request

A pull request is never opened by default. It needs a GitHub token with contents write scope, set as `PATCHBUDGET_GITHUB_TOKEN`, and the `--open-pr` flag with `--github-repo owner/repo`. The call itself lives in `src/patchbudget/github.py` in `create_pull_request`.
