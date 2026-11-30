"""FastAPI app. Scans run against a local path or a GitHub repo,
and every result is stored in SQLite. The dashboard is served from
frontend/dist when it has been built.
"""

from __future__ import annotations

from pathlib import Path

from fastapi import FastAPI, HTTPException
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel

from .config import get_settings
from .github import GitHubClient
from .nvd import NvdClient
from .scanner import scan_target
from .schemas import ScanResult
from .store import get_scan, list_scans, save_scan

app = FastAPI(title="PatchBudget", version="0.1.0")
settings = get_settings()


class ScanRequest(BaseModel):
    """What the dashboard sends to start a scan."""

    target: str = "data/samples/sample-python-repo"
    github_repo: str | None = None


@app.get("/health")
def health() -> dict[str, str]:
    """Liveness check."""
    return {"status": "ok", "service": "patchbudget", "version": "0.1.0"}


@app.post("/v1/scans", response_model=ScanResult)
def create_scan(request: ScanRequest) -> ScanResult:
    """Scan a local path, or a GitHub repo given as owner/repo."""
    if request.github_repo:
        owner, _, repo = request.github_repo.partition("/")
        client = GitHubClient(settings)
        tree = client.list_tree(owner, repo)
        target = Path(settings.cache_dir) / f"github-{owner}-{repo}"
        target.mkdir(parents=True, exist_ok=True)
        for rel in tree:
            if rel.endswith(("requirements.txt", "pyproject.toml", "package.json")):
                text = client.get_file(owner, repo, rel)
                if text is not None:
                    dest = target / rel
                    dest.parent.mkdir(parents=True, exist_ok=True)
                    dest.write_text(text, encoding="utf-8")
        result = scan_target(target, settings)
    else:
        target = Path(request.target)
        if not target.exists():
            raise HTTPException(status_code=404, detail="target path not found")
        result = scan_target(target, settings)
    save_scan(settings.database_path, result)
    return result


@app.get("/v1/scans")
def scans() -> list[dict[str, object]]:
    """List stored scans, newest first."""
    return list_scans(settings.database_path)


@app.get("/v1/scans/{scan_id}")
def one_scan(scan_id: str) -> dict[str, object]:
    """Return one stored scan."""
    found = get_scan(settings.database_path, scan_id)
    if found is None:
        raise HTTPException(status_code=404, detail="scan not found")
    return found


@app.get("/v1/cves/{cve_id}")
def one_cve(cve_id: str) -> dict[str, object]:
    """Fetch one CVE live from NVD."""
    record = NvdClient(settings).fetch_cve(cve_id)
    if record is None:
        raise HTTPException(status_code=502, detail="NVD did not return that CVE")
    return record.model_dump()


@app.get("/v1/metrics")
def metrics() -> dict[str, object]:
    """Counts across stored scans."""
    stored = list_scans(settings.database_path)
    confirmed = 0
    filtered = 0
    for item in stored:
        value = item.get("confirmed")
        if isinstance(value, int):
            confirmed += value
        value = item.get("filtered")
        if isinstance(value, int):
            filtered += value
    return {"total_scans": len(stored), "confirmed": confirmed, "filtered": filtered}


_DIST = Path(__file__).resolve().parents[2] / "frontend" / "dist"
if _DIST.exists():
    app.mount("/", StaticFiles(directory=str(_DIST), html=True), name="dashboard")
