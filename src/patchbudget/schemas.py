"""Pydantic schemas. These are the only shapes the API, store, and CLI share."""

from __future__ import annotations

from datetime import datetime
from enum import Enum

from pydantic import BaseModel, Field


class Severity(str, Enum):
    """CVSS severity, in the words NVD uses."""

    CRITICAL = "CRITICAL"
    HIGH = "HIGH"
    MEDIUM = "MEDIUM"
    LOW = "LOW"
    NONE = "NONE"
    UNKNOWN = "UNKNOWN"


class Reachability(str, Enum):
    """What the AST scan proved about one vulnerability in this repo."""

    CONFIRMED_REACHABLE = "CONFIRMED_REACHABLE"
    IMPORTED_ONLY = "IMPORTED_ONLY"
    NOT_IMPORTED = "NOT_IMPORTED"
    FALSE_POSITIVE_FILTERED = "FALSE_POSITIVE_FILTERED"


class Dependency(BaseModel):
    """One dependency found in a manifest file."""

    name: str
    version: str
    ecosystem: str = "PyPI"
    manifest: str = ""


class CveRecord(BaseModel):
    """One CVE, parsed from the NVD record into the fields we use."""

    cve_id: str
    summary: str = ""
    severity: Severity = Severity.UNKNOWN
    cvss_score: float | None = None
    cwe: str | None = None
    published: str | None = None
    last_modified: str | None = None
    vuln_status: str | None = None
    references: list[str] = Field(default_factory=list)
    # CPE version bounds from the NVD configurations block, if any.
    version_start_including: str | None = None
    version_end_excluding: str | None = None
    version_end_including: str | None = None


class Finding(BaseModel):
    """One vulnerability matched to one dependency, with reachability evidence."""

    cve_id: str
    package: str
    installed_version: str
    ecosystem: str = "PyPI"
    severity: Severity = Severity.UNKNOWN
    cvss_score: float | None = None
    summary: str = ""
    vulnerable_range: str = ""
    first_patched_version: str | None = None
    reachability: Reachability = Reachability.NOT_IMPORTED
    evidence: list[str] = Field(default_factory=list)
    source: str = "OSV"


class CostEstimate(BaseModel):
    """Cost impact of the fix work, from real token counts and a dated price table."""

    input_tokens: int = 0
    output_tokens: int = 0
    model: str = ""
    cost_usd: float = 0.0
    price_table_checked: str = ""


class FixDraft(BaseModel):
    """A fix that can be opened as a pull request. Nothing here is applied."""

    package: str
    from_version: str
    to_version: str
    diff: str = ""
    pr_title: str = ""
    pr_body: str = ""


class ScanResult(BaseModel):
    """The result of one scan, stored in SQLite and returned by the API."""

    scan_id: str
    target: str
    created_at: datetime
    dependencies: list[Dependency] = Field(default_factory=list)
    findings: list[Finding] = Field(default_factory=list)
    fixes: list[FixDraft] = Field(default_factory=list)
    cost: CostEstimate = Field(default_factory=CostEstimate)
    candidates: int = 0
    confirmed: int = 0
    filtered: int = 0
    live: bool = False
    notes: list[str] = Field(default_factory=list)
