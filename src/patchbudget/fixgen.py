"""Fix drafts: bump a dependency to its first patched version and
write the unified diff and pull request body. Nothing here applies
a change or opens a pull request; that step is a separate, gated
action in the CLI.
"""

from __future__ import annotations

import difflib

from .schemas import Finding, FixDraft


def build_fix(finding: Finding, manifest_text: str, manifest_name: str) -> FixDraft | None:
    """Build a fix draft for one finding, or None with no patched version."""
    if not finding.first_patched_version:
        return None
    old_lines = manifest_text.splitlines(keepends=True)
    new_lines: list[str] = []
    changed = False
    for line in old_lines:
        if finding.package.lower() in line.lower() and not line.strip().startswith("#"):
            if manifest_name == "package.json":
                new_lines.append(line.replace(finding.installed_version, finding.first_patched_version))
                changed = True
            else:
                new_lines.append(f"{finding.package}=={finding.first_patched_version}\n")
                changed = True
        else:
            new_lines.append(line)
    if not changed:
        new_lines.append(f"{finding.package}=={finding.first_patched_version}\n")
    diff = "".join(
        difflib.unified_diff(
            old_lines,
            new_lines,
            fromfile=f"a/{manifest_name}",
            tofile=f"b/{manifest_name}",
        )
    )
    title = f"Fix {finding.cve_id}: bump {finding.package} to {finding.first_patched_version}"
    evidence = "\n".join(f"- {item}" for item in finding.evidence) or "- No call sites found."
    body = (
        f"## Security fix\n\n"
        f"**{finding.cve_id}** ({finding.severity.value}, CVSS {finding.cvss_score}) "
        f"affects {finding.package} {finding.installed_version}.\n\n"
        f"{finding.summary}\n\n"
        f"Vulnerable range: {finding.vulnerable_range or 'see advisory'}\n"
        f"First patched version: {finding.first_patched_version}\n\n"
        f"## Reachability\n\n"
        f"Reachability: {finding.reachability.value}\n{evidence}\n\n"
        f"## Test plan\n\n"
        f"- Run the project test suite.\n"
        f"- Re-run `patchbudget scan` and confirm this finding is gone.\n"
    )
    return FixDraft(
        package=finding.package,
        from_version=finding.installed_version,
        to_version=finding.first_patched_version,
        diff=diff,
        pr_title=title,
        pr_body=body,
    )
