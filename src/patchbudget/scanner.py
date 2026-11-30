"""The scan pipeline. One function, one claim at a time:

1. Parse manifests under the target directory.
2. For each dependency, query OSV for the vulnerabilities that
   affect the installed version. NVD is consulted for CVE detail
   (severity and summary) when OSV gives a CVE id.
3. Run the AST reachability check. A match with no reached call
   is filtered out of the confirmed list.
4. Draft a fix for each confirmed finding and price the work.
"""

from __future__ import annotations

import uuid
from datetime import UTC, datetime
from pathlib import Path

from .config import Settings
from .cost import estimate_cost
from .deps import find_dependencies
from .fixgen import build_fix
from .github import GitHubClient, advisory_range
from .nvd import NvdClient
from .osv import OsvClient
from .reachability import analyse_package
from .schemas import CostEstimate, Finding, FixDraft, Reachability, ScanResult


def scan_target(
    target: Path,
    settings: Settings,
    nvd: NvdClient | None = None,
    osv: OsvClient | None = None,
    github: GitHubClient | None = None,
) -> ScanResult:
    """Scan a local directory and return its ScanResult."""
    nvd_client = nvd or NvdClient(settings)
    osv_client = osv or OsvClient(settings)
    github_client = github or GitHubClient(settings)
    deps = find_dependencies(target)
    findings: list[Finding] = []
    notes: list[str] = []
    live = False
    for dep in deps:
        if not dep.version:
            notes.append(f"{dep.name} has no pinned version in {dep.manifest}; skipped.")
            continue
        matches = osv_client.query(dep.name, dep.version, dep.ecosystem)
        if matches:
            live = True
        for match in matches:
            cve_ids = match.get("cve_ids", [])
            cve_id = str(cve_ids[0]) if isinstance(cve_ids, list) and cve_ids else str(match.get("id", ""))
            summary = str(match.get("summary", ""))
            severity = None
            score = None
            if cve_id:
                record = nvd_client.fetch_cve(cve_id)
                if record is not None:
                    live = True
                    summary = record.summary or summary
                    severity = record.severity
                    score = record.cvss_score
            if not cve_id:
                continue
            # GitHub advisory corroboration for the range and patch version.
            patched = match.get("first_patched_version")
            vuln_range = str(match.get("vulnerable_range", ""))
            advisories = github_client.list_advisories(cve_id)
            for advisory in advisories:
                adv_range, adv_patched, adv_summary = advisory_range(advisory)
                if adv_range and not vuln_range:
                    vuln_range = adv_range
                if adv_patched and not patched:
                    patched = adv_patched
                if adv_summary and not summary:
                    summary = adv_summary
            reach, evidence = analyse_package(target, dep.name)
            if reach == Reachability.IMPORTED_ONLY or reach == Reachability.NOT_IMPORTED:
                reach = Reachability.FALSE_POSITIVE_FILTERED
            from .schemas import Severity

            findings.append(
                Finding(
                    cve_id=cve_id,
                    package=dep.name,
                    installed_version=dep.version,
                    ecosystem=dep.ecosystem,
                    severity=severity or Severity.UNKNOWN,
                    cvss_score=score,
                    summary=summary,
                    vulnerable_range=vuln_range,
                    first_patched_version=str(patched) if patched else None,
                    reachability=reach,
                    evidence=evidence,
                    source="OSV",
                )
            )
    # OSV can return the same CVE twice, once per alias (GHSA and
    # PYSEC). Deduplicate by CVE and package so the count is honest.
    seen: dict[tuple[str, str], Finding] = {}
    for finding in findings:
        key = (finding.cve_id, finding.package)
        if key not in seen:
            seen[key] = finding
        elif finding.first_patched_version and not seen[key].first_patched_version:
            seen[key].first_patched_version = finding.first_patched_version
    findings = list(seen.values())
    confirmed = [f for f in findings if f.reachability == Reachability.CONFIRMED_REACHABLE]
    filtered = [f for f in findings if f.reachability == Reachability.FALSE_POSITIVE_FILTERED]
    fixes: list[FixDraft] = []
    for finding in confirmed:
        manifest_name = "requirements.txt"
        manifest_path = target / manifest_name
        if not manifest_path.exists():
            manifest_path = target / "package.json"
            manifest_name = "package.json"
        text = manifest_path.read_text(encoding="utf-8", errors="ignore") if manifest_path.exists() else ""
        fix = build_fix(finding, text, manifest_name)
        if fix is not None:
            existing = next((x for x in fixes if x.package == fix.package), None)
            if existing is None:
                fixes.append(fix)
            else:
                from .versions import compare_versions

                if compare_versions(fix.to_version, existing.to_version) > 0:
                    fixes.remove(existing)
                    fixes.append(fix)
    # Cost: price the LLM work of writing and reviewing the fix drafts.
    fix_text = "\n".join(f.pr_body for f in fixes)
    cost: CostEstimate = CostEstimate()
    if fix_text:
        cost = estimate_cost(
            "Review the findings and draft fixes.",
            fix_text,
            "openai/gpt-oss-120b",
            settings.price_table_path,
        )
    return ScanResult(
        scan_id="SCAN-" + uuid.uuid4().hex[:8].upper(),
        target=str(target),
        created_at=datetime.now(UTC),
        dependencies=deps,
        findings=findings,
        fixes=fixes,
        cost=cost,
        candidates=len(findings),
        confirmed=len(confirmed),
        filtered=len(filtered),
        live=live,
        notes=notes,
    )
