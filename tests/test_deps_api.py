"""Tests for manifest parsing, the store, and the API."""

from datetime import UTC
from pathlib import Path

from fastapi.testclient import TestClient

from patchbudget.api import app
from patchbudget.deps import parse_package_json_text, parse_pyproject_text, parse_requirements_text
from patchbudget.schemas import ScanResult
from patchbudget.store import get_scan, list_scans, save_scan

ROOT = Path(__file__).resolve().parents[1]


def test_parse_requirements() -> None:
    """requirements.txt pins are parsed with name and version."""
    deps = parse_requirements_text("urllib3==1.24.1\nrequests>=2.31.0\n", "requirements.txt")
    assert deps[0].name == "urllib3"
    assert deps[0].version == "1.24.1"
    assert deps[1].name == "requests"


def test_parse_pyproject() -> None:
    """PEP 621 dependencies are parsed."""
    text = '[project]\ndependencies = ["urllib3==1.24.1"]\n'
    deps = parse_pyproject_text(text, "pyproject.toml")
    assert deps[0].name == "urllib3"
    assert deps[0].version == "1.24.1"


def test_parse_package_json() -> None:
    """package.json dependencies are parsed as npm."""
    deps = parse_package_json_text('{"dependencies": {"lodash": "^4.17.20"}}', "package.json")
    assert deps[0].name == "lodash"
    assert deps[0].version == "4.17.20"
    assert deps[0].ecosystem == "npm"


def test_store_round_trip(tmp_path: Path) -> None:
    """A scan saved to SQLite can be read back."""
    from datetime import datetime

    result = ScanResult(
        scan_id="SCAN-TEST01",
        target="sample",
        created_at=datetime.now(UTC),
        candidates=1,
        confirmed=1,
    )
    db = tmp_path / "test.db"
    save_scan(db, result)
    stored = get_scan(db, "SCAN-TEST01")
    assert stored is not None
    assert stored["scan_id"] == "SCAN-TEST01"
    assert len(list_scans(db)) == 1


def test_api_health_and_metrics() -> None:
    """Health and metrics endpoints answer."""
    client = TestClient(app)
    assert client.get("/health").json()["status"] == "ok"
    metrics = client.get("/v1/metrics").json()
    assert "total_scans" in metrics
