"""Live GitHub API client, written from scratch for this project.

Docs: https://docs.github.com/en/rest
Contents and tree endpoints read a repo. The SBOM endpoint is
async-only since 2026-11-13: generate a report, then fetch it by
uuid. The sync SBOM endpoint is closed and is never called here.
Advisories are public; Dependabot alerts need a token with the
security_events scope. Creating a pull request is gated behind a
token and an explicit flag in the CLI, never done by default.
"""

from __future__ import annotations

import base64

import httpx

from .config import Settings
from .http import make_client


def _headers(settings: Settings) -> dict[str, str]:
    headers = {
        "Accept": "application/vnd.github+json",
        "X-GitHub-Api-Version": "2026-03-10",
        "User-Agent": "PatchBudget/0.1.0",
    }
    if settings.github_token:
        headers["Authorization"] = f"Bearer {settings.github_token}"
    return headers


class GitHubClient:
    """Read-only GitHub access, plus an opt-in pull request path."""

    def __init__(self, settings: Settings) -> None:
        self.settings = settings

    def get_file(self, owner: str, repo: str, path: str) -> str | None:
        """Return the decoded text of one file in a repo, or None."""
        try:
            with make_client() as client:
                response = client.get(
                    f"{self.settings.github_base_url}/repos/{owner}/{repo}/contents/{path}",
                    headers=_headers(self.settings),
                )
                if response.status_code == 404:
                    return None
                response.raise_for_status()
                payload = response.json()
        except (httpx.HTTPError, ValueError):
            return None
        content = payload.get("content", "")
        if not content:
            return None
        try:
            return base64.b64decode(content).decode("utf-8", errors="ignore")
        except ValueError:
            return None

    def list_tree(self, owner: str, repo: str) -> list[str]:
        """Return the file paths in the default branch, or an empty list."""
        try:
            with make_client() as client:
                response = client.get(
                    f"{self.settings.github_base_url}/repos/{owner}/{repo}/git/trees/HEAD",
                    params={"recursive": "1"},
                    headers=_headers(self.settings),
                )
                response.raise_for_status()
                payload = response.json()
        except (httpx.HTTPError, ValueError):
            return []
        return [str(t.get("path", "")) for t in payload.get("tree", []) if isinstance(t, dict)]

    def generate_sbom(self, owner: str, repo: str) -> str | None:
        """Start an async SBOM report. Returns its uuid, or None.

        The report is fetched separately with fetch_sbom_report.
        """
        try:
            with make_client() as client:
                response = client.get(
                    f"{self.settings.github_base_url}/repos/{owner}/{repo}/dependency-graph/sbom/generate-report",
                    headers=_headers(self.settings),
                )
                response.raise_for_status()
                return str(response.json().get("uuid", ""))
        except (httpx.HTTPError, ValueError):
            return None

    def fetch_sbom_report(self, owner: str, repo: str, uuid: str) -> dict[str, object] | None:
        """Fetch a generated SBOM report by uuid. Returns None until ready."""
        try:
            with make_client() as client:
                response = client.get(
                    f"{self.settings.github_base_url}/repos/{owner}/{repo}/dependency-graph/sbom/fetch-report/{uuid}",
                    headers=_headers(self.settings),
                )
                if response.status_code in (202, 404):
                    return None
                response.raise_for_status()
                payload = response.json()
                return payload if isinstance(payload, dict) else None
        except (httpx.HTTPError, ValueError):
            return None

    def list_advisories(self, cve_id: str) -> list[dict[str, object]]:
        """Return GitHub advisories for one CVE id. Public, no token needed."""
        try:
            with make_client() as client:
                response = client.get(
                    f"{self.settings.github_base_url}/advisories",
                    params={"cve_id": cve_id},
                    headers=_headers(self.settings),
                )
                response.raise_for_status()
                payload = response.json()
        except (httpx.HTTPError, ValueError):
            return []
        return [item for item in payload if isinstance(item, dict)]

    def create_pull_request(
        self, owner: str, repo: str, title: str, body: str, head: str, base: str = "main"
    ) -> dict[str, object] | None:
        """Open a pull request. Only call this with a token and explicit user approval."""
        if not self.settings.github_token:
            return None
        try:
            with make_client() as client:
                response = client.post(
                    f"{self.settings.github_base_url}/repos/{owner}/{repo}/pulls",
                    json={"title": title, "body": body, "head": head, "base": base},
                    headers=_headers(self.settings),
                )
                response.raise_for_status()
                payload = response.json()
                return payload if isinstance(payload, dict) else None
        except (httpx.HTTPError, ValueError):
            return None


def advisory_range(advisory: dict[str, object]) -> tuple[str, str | None, str]:
    """Extract (range, first patched version, summary) from one advisory."""
    summary = str(advisory.get("summary", ""))
    vulns = advisory.get("vulnerabilities", [])
    if isinstance(vulns, list) and vulns and isinstance(vulns[0], dict):
        first = vulns[0]
        return (
            str(first.get("vulnerable_version_range", "")),
            str(first["first_patched_version"]) if first.get("first_patched_version") else None,
            summary,
        )
    return ("", None, summary)
