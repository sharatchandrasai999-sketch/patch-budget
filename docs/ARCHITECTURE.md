# Architecture

```
Repo manifests
        |
        v
  deps.py - parse requirements.txt, pyproject.toml, package.json
        |
        v
  osv.py - OSV query, the primary version-range match
  nvd.py - NVD detail: severity, CVSS, CWE, references
  github.py - GitHub advisories, SBOM (async), optional PR
        |
        v
  reachability.py - Python ast + JS import scan, confirmed vs filtered
        |
        v
  fixgen.py - bump to first patched version, diff + PR body
  cost.py - token counts times the dated price table
        |
        v
  store.py - SQLite via SQLAlchemy
  api.py - FastAPI, serves the dashboard from frontend/dist
  cli.py - Typer: scan, demo, serve
```

## Why OSV first

NVD CPE data is analyst assigned and lossy, and a fresh CVE can have no CPE block at all. OSV records carry a vulnerable version range and a first patched version per ecosystem, which is the reliable match for Python and npm. NVD is used for severity and summary, GitHub advisories for corroboration.

## Why the deterministic engine decides

Reachability is a property of the repo's own code, not a model judgement. The AST scan proves a call or it does not. A model is never asked to decide reachability, and no model output changes a verdict.

## Sync design for NVD

Without a key, NVD allows 5 requests per 30 seconds. The client waits 6 seconds between calls, honours Retry-After, and caches each CVE on disk under data/cache. A large scan should use a key (50 per 30 seconds) and an incremental sync by lastModified date, which is a documented next step, not yet built.
