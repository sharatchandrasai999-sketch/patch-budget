"""Tests for the version matcher."""

from patchbudget.versions import compare_versions, version_in_osv_events, version_in_range


def test_range_bounds() -> None:
    """A version inside the bounds matches, one at the end does not."""
    assert version_in_range("1.24.1", ">= 1.24, < 1.24.2")
    assert not version_in_range("1.24.2", ">= 1.24, < 1.24.2")
    assert not version_in_range("1.23.0", ">= 1.24, < 1.24.2")


def test_exact_and_compatible() -> None:
    """Exact pins and compatible releases behave as expected."""
    assert version_in_range("2.31.0", "== 2.31.0")
    assert not version_in_range("2.32.0", "== 2.31.0")
    assert version_in_range("1.24.1", "~= 1.24.0")
    assert not version_in_range("1.25.0", "~= 1.24.0")


def test_or_alternatives() -> None:
    """Either side of an OR range can match."""
    assert version_in_range("2.4.9", "< 1.0 || >= 2.0, < 2.5")
    assert not version_in_range("1.5.0", "< 1.0 || >= 2.0, < 2.5")
    assert not version_in_range("", ">= 1.0")


def test_compare() -> None:
    """Version comparison orders by numeric parts."""
    assert compare_versions("1.24.1", "1.24.2") == -1
    assert compare_versions("1.25.8", "1.25.8") == 0
    assert compare_versions("2.0", "1.9.9") == 1


def test_osv_events() -> None:
    """OSV introduced and fixed events bound the affected range."""
    events = [{"introduced": "1.24"}, {"fixed": "1.24.2"}]
    assert version_in_osv_events("1.24.1", events)
    assert not version_in_osv_events("1.24.2", events)
    assert not version_in_osv_events("1.23.0", events)
    assert version_in_osv_events("1.24.1", [{"introduced": "0"}])
