# Changelog

## 0.1.0 — 2026-11-30

First release, built from scratch.

- Live NVD API 2.0 client with cache, rate limiting, and Retry-After handling.
- Live OSV query as the primary version-range match, GitHub advisories as corroboration.
- AST reachability scan for Python and JavaScript, with false-positive filtering.
- Fix drafts: bump to first patched version, unified diff, pull request body.
- Fresh cost math with a dated price table.
- FastAPI, SQLite store, Typer CLI, React and TypeScript dashboard.
- 22 tests, 20 of 20 evals correct.
