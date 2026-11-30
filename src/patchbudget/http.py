"""HTTP client helper.

This VM sets NO_PROXY entries with brackets such as ``[::1]``,
which crash httpx when it builds URL patterns from them. This
helper strips the brackets from NO_PROXY before any client is
built, and keeps the egress proxy from the environment so live
calls still work.
"""

from __future__ import annotations

import os

import httpx


def _sanitize_no_proxy() -> None:
    """Remove bracketed entries from NO_PROXY in this process."""
    for key in ("NO_PROXY", "no_proxy"):
        raw = os.environ.get(key, "")
        if "[" not in raw:
            continue
        cleaned = ",".join(part for part in raw.split(",") if "[" not in part and "]" not in part)
        os.environ[key] = cleaned


def make_client(timeout: float = 30.0) -> httpx.Client:
    """Return an httpx client that works on this machine."""
    _sanitize_no_proxy()
    return httpx.Client(timeout=timeout)
