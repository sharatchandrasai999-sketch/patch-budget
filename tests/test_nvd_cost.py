"""Tests for NVD parsing, OSV parsing, and cost math."""

from pathlib import Path

from patchbudget.cost import estimate_cost, estimate_tokens
from patchbudget.nvd import parse_nvd_record
from patchbudget.osv import parse_osv_record
from patchbudget.schemas import Severity

PRICES = Path(__file__).resolve().parents[1] / "data" / "prices" / "prices.json"


def test_parse_nvd_record_with_cvss() -> None:
    """A record with a CVSS block parses severity and score."""
    raw = {
        "id": "CVE-2019-11324",
        "descriptions": [{"lang": "en", "value": "urllib3 mishandles CA certificates."}],
        "published": "2019-04-18T21:29:00.883",
        "vulnStatus": "Modified",
        "metrics": {"cvssMetricV30": [{"cvssData": {"baseScore": 7.5, "baseSeverity": "HIGH"}}]},
        "weaknesses": [{"description": [{"value": "CWE-295"}]}],
        "configurations": [],
        "references": [{"url": "https://example.com/advisory"}],
    }
    record = parse_nvd_record(raw)
    assert record.cve_id == "CVE-2019-11324"
    assert record.severity == Severity.HIGH
    assert record.cvss_score == 7.5
    assert record.cwe == "CWE-295"


def test_parse_nvd_record_awaiting_analysis() -> None:
    """A record with no CVSS block is UNKNOWN, not invented."""
    raw = {"id": "CVE-2026-70193", "descriptions": [{"lang": "en", "value": "New."}], "vulnStatus": "Awaiting Analysis"}
    record = parse_nvd_record(raw)
    assert record.severity == Severity.UNKNOWN
    assert record.cvss_score is None


def test_parse_osv_record_affected() -> None:
    """OSV events mark an affected version and give the fix version."""
    raw = {
        "id": "GHSA-test",
        "aliases": ["CVE-2019-11324"],
        "summary": "urllib3 issue",
        "affected": [
            {
                "package": {"name": "urllib3", "ecosystem": "PyPI"},
                "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "0"}, {"fixed": "1.24.2"}]}],
            }
        ],
    }
    parsed = parse_osv_record(raw, "urllib3", "1.24.1", "PyPI")
    assert parsed is not None
    assert parsed["first_patched_version"] == "1.24.2"
    assert parsed["cve_ids"] == ["CVE-2019-11324"]


def test_parse_osv_record_not_affected() -> None:
    """A version at or after the fix is not affected."""
    raw = {
        "id": "GHSA-test",
        "aliases": ["CVE-2019-11324"],
        "affected": [
            {
                "package": {"name": "urllib3", "ecosystem": "PyPI"},
                "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "0"}, {"fixed": "1.24.2"}]}],
            }
        ],
    }
    assert parse_osv_record(raw, "urllib3", "1.24.2", "PyPI") is None


def test_cost_math() -> None:
    """Cost is tokens times price over one million, from the dated table."""
    estimate = estimate_cost("x" * 4000, "y" * 4000, "openai/gpt-oss-120b", PRICES)
    assert estimate.input_tokens == 1000
    assert estimate.output_tokens == 1000
    assert estimate.cost_usd == round((1000 * 0.15 + 1000 * 0.60) / 1_000_000, 6)
    assert estimate.price_table_checked == "2026-11-30"


def test_token_estimate() -> None:
    """Token estimation is four characters per token."""
    assert estimate_tokens("abcd") == 1
    assert estimate_tokens("") == 0
