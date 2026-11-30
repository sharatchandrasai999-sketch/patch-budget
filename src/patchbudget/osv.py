"""Live OSV API client. OSV is the reliable version-range match for
Python and npm: each record carries a vulnerable version range and a
first patched version, where NVD only carries lossy CPE bounds.

Docs: https://ossf.github.io/osv-schema/  POST /v1/query
"""

from __future__ import annotations

from typing import cast

import httpx

from .config import Settings
from .http import make_client
from .versions import version_in_osv_events, version_in_range


def parse_osv_record(raw: dict[str, object], package: str, version: str, ecosystem: str) -> dict[str, object] | None:
    """Turn one OSV vuln record into a match dict, or None if not affected.

    Checks the affected ranges for this package and version first.
    GHSA vulnerable_version_range is preferred; OSV events are next.
    """
    vuln_id = str(raw.get("id", ""))
    aliases = cast(list[object], raw.get("aliases", []))
    cve_ids = [str(a) for a in aliases if str(a).startswith("CVE-")]
    summary = str(raw.get("summary", "") or raw.get("details", "") or "")
    affected = raw.get("affected", [])
    matched_range = ""
    first_patched: str | None = None
    affected_flag = False
    if isinstance(affected, list):
        for entry in affected:
            if not isinstance(entry, dict):
                continue
            pkg = entry.get("package", {})
            if isinstance(pkg, dict) and pkg.get("name", "").lower() != package.lower():
                continue
            ranges = entry.get("ranges", [])
            if isinstance(ranges, list):
                for rng in ranges:
                    if not isinstance(rng, dict):
                        continue
                    events = rng.get("events", [])
                    if isinstance(events, list) and version_in_osv_events(version, events):
                        affected_flag = True
                        for event in events:
                            if isinstance(event, dict) and "fixed" in event:
                                first_patched = str(event["fixed"])
            versions = entry.get("versions", [])
            if isinstance(versions, list) and version in [str(v) for v in versions]:
                affected_flag = True
            # GHSA style range, when present in the raw record.
            if "vulnerable_version_range" in entry:
                matched_range = str(entry["vulnerable_version_range"])
                if version_in_range(version, matched_range):
                    affected_flag = True
    database = raw.get("database_specific", {})
    if isinstance(database, dict):
        for key in ("vulnerable_version_range", "first_patched_version"):
            if database.get(key):
                if key == "vulnerable_version_range":
                    matched_range = str(database[key])
                    if version_in_range(version, matched_range):
                        affected_flag = True
                else:
                    first_patched = str(database[key])
    if not affected_flag:
        return None
    return {
        "id": vuln_id,
        "cve_ids": cve_ids,
        "summary": summary,
        "vulnerable_range": matched_range,
        "first_patched_version": first_patched,
        "ecosystem": ecosystem,
    }


class OsvClient:
    """Query OSV for the vulnerabilities affecting one package version."""

    def __init__(self, settings: Settings) -> None:
        self.settings = settings

    def query(self, package: str, version: str, ecosystem: str) -> list[dict[str, object]]:
        """Return the OSV records affecting ``package`` at ``version``."""
        if not version:
            return []
        try:
            with make_client() as client:
                response = client.post(
                    f"{self.settings.osv_base_url}/query",
                    json={"package": {"name": package, "ecosystem": ecosystem}, "version": version},
                    headers={"User-Agent": "PatchBudget/0.1.0"},
                )
                response.raise_for_status()
                payload = response.json()
        except (httpx.HTTPError, ValueError):
            return []
        out: list[dict[str, object]] = []
        for raw in payload.get("vulns", []):
            if isinstance(raw, dict):
                parsed = parse_osv_record(raw, package, version, ecosystem)
                if parsed is not None:
                    out.append(parsed)
        return out
