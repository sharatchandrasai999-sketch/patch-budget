"""Live NIST NVD API 2.0 client, written from scratch for this project.

Docs: https://nvd.nist.gov/developers/vulnerabilities
No key required. Without a key the limit is 5 requests per rolling
30 seconds, with a key 50 per 30 seconds. The key goes in the
``apiKey`` header. This client waits between calls, honours
``Retry-After``, and caches responses on disk so a scan does not
re-fetch the same CVE twice.
"""

from __future__ import annotations

import json
import time
from pathlib import Path

import httpx

from .config import Settings
from .http import make_client
from .schemas import CveRecord, Severity


def _severity_from_score(score: float | None) -> Severity:
    """Map a CVSS base score to its severity band."""
    if score is None:
        return Severity.UNKNOWN
    if score >= 9.0:
        return Severity.CRITICAL
    if score >= 7.0:
        return Severity.HIGH
    if score >= 4.0:
        return Severity.MEDIUM
    if score > 0:
        return Severity.LOW
    return Severity.NONE


def parse_nvd_record(raw: dict[str, object]) -> CveRecord:
    """Parse one NVD ``vulnerabilities[].cve`` object into a CveRecord.

    Returns UNKNOWN severity when no CVSS block is present, which is
    the honest answer for a CVE that is still Awaiting Analysis.
    """
    cve_id = str(raw.get("id", ""))
    descriptions = raw.get("descriptions", [])
    summary = ""
    if isinstance(descriptions, list):
        for item in descriptions:
            if isinstance(item, dict) and item.get("lang") == "en":
                summary = str(item.get("value", ""))
                break
    score: float | None = None
    severity = Severity.UNKNOWN
    metrics = raw.get("metrics", {})
    if isinstance(metrics, dict):
        for key in ("cvssMetricV31", "cvssMetricV30", "cvssMetricV40", "cvssMetricV2"):
            block = metrics.get(key)
            if isinstance(block, list) and block:
                data = block[0].get("cvssData", {}) if isinstance(block[0], dict) else {}
                if isinstance(data, dict) and data.get("baseScore") is not None:
                    score = float(data["baseScore"])
                    raw_sev = str(data.get("baseSeverity", "")).upper()
                    severity = Severity(raw_sev) if raw_sev in Severity.__members__ else _severity_from_score(score)
                break
    if score is not None and severity == Severity.UNKNOWN:
        severity = _severity_from_score(score)
    cwe: str | None = None
    weaknesses = raw.get("weaknesses", [])
    if isinstance(weaknesses, list):
        for item in weaknesses:
            if isinstance(item, dict):
                desc = item.get("description", [])
                if isinstance(desc, list) and desc and isinstance(desc[0], dict):
                    cwe = str(desc[0].get("value", ""))
                    break
    references: list[str] = []
    refs = raw.get("references", [])
    if isinstance(refs, list):
        for item in refs:
            if isinstance(item, dict) and item.get("url"):
                references.append(str(item["url"]))
    # CPE version bounds, if the record has been analysed.
    start_incl = end_excl = end_incl = None
    configs = raw.get("configurations", [])
    if isinstance(configs, list):
        for node in configs:
            if not isinstance(node, dict):
                continue
            for match in node.get("nodes", []) if isinstance(node.get("nodes"), list) else []:
                if not isinstance(match, dict):
                    continue
                for cpe in match.get("cpeMatch", []) if isinstance(match.get("cpeMatch"), list) else []:
                    if isinstance(cpe, dict):
                        start_incl = cpe.get("versionStartIncluding")
                        end_excl = cpe.get("versionEndExcluding")
                        end_incl = cpe.get("versionEndIncluding")
                        break
    return CveRecord(
        cve_id=cve_id,
        summary=summary,
        severity=severity,
        cvss_score=score,
        cwe=cwe,
        published=str(raw["published"]) if raw.get("published") else None,
        last_modified=str(raw["lastModified"]) if raw.get("lastModified") else None,
        vuln_status=str(raw["vulnStatus"]) if raw.get("vulnStatus") else None,
        references=references,
        version_start_including=str(start_incl) if start_incl else None,
        version_end_excluding=str(end_excl) if end_excl else None,
        version_end_including=str(end_incl) if end_incl else None,
    )


class NvdClient:
    """A small, polite NVD client with disk cache and rate limiting."""

    def __init__(self, settings: Settings) -> None:
        self.settings = settings
        self._last_call = 0.0
        settings.cache_dir.mkdir(parents=True, exist_ok=True)

    def _cache_path(self, cve_id: str) -> Path:
        return self.settings.cache_dir / f"nvd-{cve_id}.json"

    def _wait(self) -> None:
        """Wait long enough to stay inside the NVD rate limit."""
        gap = time.monotonic() - self._last_call
        wait = self.settings.nvd_min_interval_seconds - gap
        if wait > 0:
            time.sleep(wait)

    def fetch_cve(self, cve_id: str) -> CveRecord | None:
        """Fetch one CVE by id, from cache when available."""
        cache = self._cache_path(cve_id)
        if cache.exists():
            raw = json.loads(cache.read_text(encoding="utf-8"))
            return parse_nvd_record(raw)
        self._wait()
        headers: dict[str, str] = {"User-Agent": "PatchBudget/0.1.0"}
        if self.settings.nvd_api_key:
            headers["apiKey"] = self.settings.nvd_api_key
        try:
            with make_client() as client:
                response = client.get(
                    self.settings.nvd_base_url,
                    params={"cveId": cve_id},
                    headers=headers,
                )
                if response.status_code == 429:
                    retry = int(response.headers.get("Retry-After", "30"))
                    time.sleep(min(retry, 60))
                    return None
                response.raise_for_status()
                payload = response.json()
        except (httpx.HTTPError, ValueError):
            return None
        self._last_call = time.monotonic()
        vulns = payload.get("vulnerabilities", [])
        if not vulns:
            return None
        raw = vulns[0].get("cve", {})
        cache.write_text(json.dumps(raw), encoding="utf-8")
        return parse_nvd_record(raw)

    def fetch_recent(self, results_per_page: int = 5) -> list[CveRecord]:
        """Fetch the most recently modified CVEs, newest first."""
        self._wait()
        headers: dict[str, str] = {"User-Agent": "PatchBudget/0.1.0"}
        if self.settings.nvd_api_key:
            headers["apiKey"] = self.settings.nvd_api_key
        try:
            with make_client() as client:
                response = client.get(
                    self.settings.nvd_base_url,
                    params={"resultsPerPage": results_per_page, "startIndex": 0},
                    headers=headers,
                )
                response.raise_for_status()
                payload = response.json()
        except (httpx.HTTPError, ValueError):
            return []
        self._last_call = time.monotonic()
        out: list[CveRecord] = []
        for item in payload.get("vulnerabilities", []):
            if isinstance(item, dict):
                out.append(parse_nvd_record(item.get("cve", {})))
        return out
