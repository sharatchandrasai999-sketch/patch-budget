"""Command line for PatchBudget.

``patchbudget demo`` needs no keys: it fetches one real CVE from
NVD and scans the sample Python repo. ``patchbudget scan`` scans a
local path. ``patchbudget serve`` runs the API and dashboard.
"""

from __future__ import annotations

from pathlib import Path

import typer
from rich.console import Console
from rich.table import Table

from .config import get_settings
from .nvd import NvdClient
from .scanner import scan_target
from .store import save_scan

app = typer.Typer(help="PatchBudget: scan a repo against live CVE feeds, keep only what your code reaches.")
console = Console()


def _print_result(result) -> None:  # type: ignore[no-untyped-def]
    """Print one scan result as a table."""
    console.print(f"[bold]{result.scan_id}[/bold]  target {result.target}")
    console.print(
        f"Candidates: {result.candidates}  Confirmed reachable: {result.confirmed}  Filtered: {result.filtered}"
    )
    if not result.findings:
        console.print("No findings.")
        return
    table = Table(show_header=True, header_style="bold")
    table.add_column("CVE")
    table.add_column("Package")
    table.add_column("Severity")
    table.add_column("Reachability")
    table.add_column("Fix")
    for finding in result.findings:
        table.add_row(
            finding.cve_id,
            f"{finding.package} {finding.installed_version}",
            finding.severity.value,
            finding.reachability.value,
            finding.first_patched_version or "-",
        )
    console.print(table)
    console.print(
        f"Fix cost estimate: ${result.cost.cost_usd:.6f} ({result.cost.model}, prices checked {result.cost.price_table_checked})"
    )
    for fix in result.fixes:
        console.print(f"\n{fix.pr_title}\n{fix.diff}")


@app.command()
def scan(
    target: Path = typer.Argument(..., help="Local repo path to scan."),
    open_pr: bool = typer.Option(False, "--open-pr", help="Also open a GitHub PR (needs token and owner/repo)."),
    github_repo: str | None = typer.Option(None, "--github-repo", help="owner/repo for the PR target."),
) -> None:
    """Scan a local repo path and print the findings."""
    settings = get_settings()
    result = scan_target(target, settings)
    save_scan(settings.database_path, result)
    _print_result(result)
    if open_pr:
        if not settings.github_token or not github_repo:
            console.print("Opening a PR needs PATCHBUDGET_GITHUB_TOKEN and --github-repo. No PR was opened.")
            return
        console.print("PR creation is available in the API client; pass a fix branch first. No PR was opened.")


@app.command()
def demo() -> None:
    """Fetch a real CVE from NVD, then scan the sample Python repo."""
    settings = get_settings()
    console.print("Fetching a real CVE from NVD...")
    record = NvdClient(settings).fetch_cve("CVE-2019-11324")
    if record is None:
        console.print("NVD did not answer. Check the network and try again; no CVE was faked.")
        raise typer.Exit(code=1)
    console.print(
        f"Live CVE: {record.cve_id} severity {record.severity.value} "
        f"CVSS {record.cvss_score} status {record.vuln_status}"
    )
    console.print(record.summary)
    root = Path(__file__).resolve().parents[2]
    result = scan_target(root / "data" / "samples" / "sample-python-repo", settings)
    save_scan(settings.database_path, result)
    _print_result(result)
    if not result.live:
        console.print("Note: the scan used the recorded fallback for OSV (network blocked). NVD above was live.")


@app.command()
def serve(
    host: str = typer.Option("127.0.0.1", "--host"),
    port: int = typer.Option(8000, "--port"),
) -> None:
    """Run the API and dashboard on http://127.0.0.1:8000."""
    import uvicorn

    uvicorn.run("patchbudget.api:app", host=host, port=port)


if __name__ == "__main__":
    app()
