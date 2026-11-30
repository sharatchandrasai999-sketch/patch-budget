# API

Base URL when running locally: http://127.0.0.1:8000

## GET /health

Liveness check. Returns `{"status": "ok", "service": "patchbudget", "version": "0.1.0"}`.

## POST /v1/scans

Scan a repo. Body:

```json
{"target": "data/samples/sample-python-repo"}
```

Or a GitHub repo:

```json
{"github_repo": "owner/repo"}
```

Returns a ScanResult: scan id, target, dependencies, findings with severity and reachability, fix drafts, cost estimate, and counts (candidates, confirmed, filtered). The result is stored in SQLite.

## GET /v1/scans

List stored scans, newest first.

## GET /v1/scans/{scan_id}

Return one stored scan, or 404.

## GET /v1/cves/{cve_id}

Fetch one CVE live from NVD and return the parsed record. Returns 502 when NVD does not answer.

## GET /v1/metrics

Counts across stored scans: total scans, confirmed findings, filtered findings.
