"""Tests for scan deduplication."""

from pathlib import Path

from patchbudget.config import Settings
from patchbudget.scanner import scan_target

ROOT = Path(__file__).resolve().parents[1] / "data" / "samples" / "sample-python-repo"


class FakeOsv:
    """Return the same CVE twice, as OSV does under two aliases."""

    def query(self, package: str, version: str, ecosystem: str) -> list[dict[str, object]]:
        if package == "urllib3":
            match = {
                "id": "GHSA-test",
                "cve_ids": ["CVE-2019-11324"],
                "summary": "urllib3 issue",
                "vulnerable_range": "< 1.24.2",
                "first_patched_version": "1.24.2",
                "ecosystem": "PyPI",
            }
            return [dict(match), dict(match)]
        return []


class FakeNvd:
    """No NVD detail in this test."""

    def fetch_cve(self, cve_id: str):  # type: ignore[no-untyped-def]
        return None


class FakeGitHub:
    """No advisories in this test."""

    def list_advisories(self, cve_id: str) -> list[dict[str, object]]:
        return []


def test_scan_deduplicates_duplicate_cve(tmp_path: Path) -> None:
    """The same CVE for the same package is reported once."""
    settings = Settings(
        database_path=tmp_path / "t.db", price_table_path=ROOT.parents[2] / "data" / "prices" / "prices.json"
    )
    result = scan_target(ROOT, settings, nvd=FakeNvd(), osv=FakeOsv(), github=FakeGitHub())  # type: ignore[arg-type]
    cves = [f.cve_id for f in result.findings if f.package == "urllib3"]
    assert cves == ["CVE-2019-11324"]
    assert result.candidates == len(result.findings)
