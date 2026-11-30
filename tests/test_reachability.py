"""Tests for AST reachability on the sample repos."""

from pathlib import Path

from patchbudget.reachability import analyse_package
from patchbudget.schemas import Reachability

ROOT = Path(__file__).resolve().parents[1] / "data" / "samples"


def test_urllib3_reached_in_python_sample() -> None:
    """urllib3 is called in app.py, so it is confirmed reachable."""
    reach, evidence = analyse_package(ROOT / "sample-python-repo", "urllib3")
    assert reach == Reachability.CONFIRMED_REACHABLE
    assert evidence


def test_pyyaml_imported_only_is_filtered() -> None:
    """PyYAML is imported but never called, so it is not confirmed."""
    reach, _ = analyse_package(ROOT / "sample-python-repo", "pyyaml")
    assert reach == Reachability.IMPORTED_ONLY


def test_lodash_reached_in_js_sample() -> None:
    """lodash is called in index.js, so it is confirmed reachable."""
    reach, _ = analyse_package(ROOT / "sample-js-repo", "lodash")
    assert reach == Reachability.CONFIRMED_REACHABLE


def test_qs_imported_only_in_js_sample() -> None:
    """qs is imported but never called, so it is not confirmed."""
    reach, _ = analyse_package(ROOT / "sample-js-repo", "qs")
    assert reach == Reachability.IMPORTED_ONLY


def test_missing_package_is_not_imported() -> None:
    """A package the repo never mentions is NOT_IMPORTED."""
    reach, _ = analyse_package(ROOT / "sample-python-repo", "nonexistentpkg")
    assert reach == Reachability.NOT_IMPORTED
