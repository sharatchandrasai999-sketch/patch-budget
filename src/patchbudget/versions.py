"""Version matching, written from scratch for this project.

Handles the range forms that actually appear in CVE data: comma
separated bounds (``>= 1.2, < 1.2.3``), ``==``, ``~=``, and the
``||`` separated ranges used by GitHub advisories.
"""

from __future__ import annotations

import re


def parse_version(text: str) -> tuple[int, ...]:
    """Turn ``1.24.1`` into ``(1, 24, 1)``. Non numeric parts are ignored."""
    parts: list[int] = []
    for chunk in re.split(r"[.\-+_]", text.strip()):
        digits = "".join(ch for ch in chunk if ch.isdigit())
        if digits:
            parts.append(int(digits))
        elif chunk:
            parts.append(0)
    return tuple(parts) or (0,)


def _pad(left: tuple[int, ...], right: tuple[int, ...]) -> tuple[tuple[int, ...], tuple[int, ...]]:
    """Pad two version tuples to the same length so they compare fairly."""
    size = max(len(left), len(right))
    return left + (0,) * (size - len(left)), right + (0,) * (size - len(right))


def compare_versions(left: str, right: str) -> int:
    """Return -1, 0, or 1 for left versus right."""
    a, b = _pad(parse_version(left), parse_version(right))
    if a < b:
        return -1
    if a > b:
        return 1
    return 0


def _one_bound(version: str, bound: str) -> bool:
    """Check one bound such as ``>= 1.2.3`` or ``< 2.0``."""
    bound = bound.strip()
    for op in (">=", "<=", "!=", "~=", "==", ">", "<", "="):
        if bound.startswith(op):
            other = bound[len(op) :].strip()
            cmp = compare_versions(version, other)
            if op == ">=":
                return cmp >= 0
            if op == "<=":
                return cmp <= 0
            if op == "!=":
                return cmp != 0
            if op == ">":
                return cmp > 0
            if op == "<":
                return cmp < 0
            if op in ("==", "="):
                return cmp == 0
            if op == "~=":
                # Compatible release: >= other and same leading segment.
                if cmp < 0:
                    return False
                base = parse_version(other)
                prefix = parse_version(version)[: max(1, len(base) - 1)]
                return prefix == base[: max(1, len(base) - 1)]
    return compare_versions(version, bound) == 0


def version_in_range(version: str, range_text: str) -> bool:
    """Return True when ``version`` falls inside ``range_text``.

    Empty ranges match nothing. ``||`` separates alternatives; commas
    inside one alternative are ANDed together.
    """
    text = (range_text or "").strip()
    if not text:
        return False
    for alternative in text.split("||"):
        bounds = [b.strip() for b in alternative.split(",") if b.strip()]
        if bounds and all(_one_bound(version, b) for b in bounds):
            return True
    return False


def version_in_osv_events(version: str, events: list[dict[str, str]]) -> bool:
    """Check OSV style events: introduced, fixed, limit, last_affected.

    A version is affected when it is at or after an introduced event
    and before a fixed or limit event, if those events are present.
    """
    introduced: str | None = None
    fixed: str | None = None
    limit: str | None = None
    last_affected: str | None = None
    for event in events:
        if "introduced" in event:
            introduced = event["introduced"]
        if "fixed" in event:
            fixed = event["fixed"]
        if "limit" in event:
            limit = event["limit"]
        if "last_affected" in event:
            last_affected = event["last_affected"]
    if introduced is None:
        introduced = "0"
    if compare_versions(version, introduced) < 0:
        return False
    if fixed is not None and compare_versions(version, fixed) >= 0:
        return False
    if limit is not None and compare_versions(version, limit) >= 0:
        return False
    return not (last_affected is not None and compare_versions(version, last_affected) > 0)
