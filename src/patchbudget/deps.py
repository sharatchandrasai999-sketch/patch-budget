"""Parse dependency manifests. Supports requirements.txt, PEP 621
pyproject.toml, and package.json. Lockfiles are not needed: the
manifest is the declared surface, and the scan says so in its notes.
"""

from __future__ import annotations

import json
import re
import tomllib
from pathlib import Path

from .schemas import Dependency

_REQ = re.compile(r"^\s*([A-Za-z0-9_.\-]+)\s*(.*)$")


def _clean_spec(spec: str) -> str:
    """Strip comments and environment markers from a requirement line."""
    spec = spec.split("#", 1)[0].strip()
    spec = spec.split(";", 1)[0].strip()
    return spec


def parse_requirements_text(text: str, manifest: str) -> list[Dependency]:
    """Parse a requirements.txt body into dependencies."""
    found: list[Dependency] = []
    for raw in text.splitlines():
        line = _clean_spec(raw)
        if not line or line.startswith(("-r", "-e", "--")):
            continue
        match = _REQ.match(line)
        if not match:
            continue
        name = match.group(1)
        rest = match.group(2).strip()
        version = ""
        if rest.startswith(("==", ">=")):
            version = rest[2:].strip().split(",")[0].strip()
        found.append(Dependency(name=name, version=version, ecosystem="PyPI", manifest=manifest))
    return found


def parse_pyproject_text(text: str, manifest: str) -> list[Dependency]:
    """Parse PEP 621 dependencies from a pyproject.toml body."""
    try:
        data = tomllib.loads(text)
    except tomllib.TOMLDecodeError:
        return []
    raw_deps = data.get("project", {}).get("dependencies", [])
    found: list[Dependency] = []
    for item in raw_deps:
        if not isinstance(item, str):
            continue
        line = _clean_spec(item)
        match = _REQ.match(line)
        if match:
            name = match.group(1)
            rest = match.group(2).strip()
            version = ""
            if rest.startswith("=="):
                version = rest[2:].strip().split(",")[0].strip()
            found.append(Dependency(name=name, version=version, ecosystem="PyPI", manifest=manifest))
    return found


def parse_package_json_text(text: str, manifest: str) -> list[Dependency]:
    """Parse dependencies and devDependencies from package.json."""
    try:
        data = json.loads(text)
    except json.JSONDecodeError:
        return []
    found: list[Dependency] = []
    for section in ("dependencies", "devDependencies"):
        block = data.get(section, {})
        if isinstance(block, dict):
            for name, version in block.items():
                clean = str(version).lstrip("^~>=<").strip()
                found.append(Dependency(name=name, version=clean, ecosystem="npm", manifest=manifest))
    return found


def parse_manifest(path: Path) -> list[Dependency]:
    """Parse one manifest file by its name."""
    text = path.read_text(encoding="utf-8", errors="ignore")
    if path.name == "requirements.txt":
        return parse_requirements_text(text, path.name)
    if path.name == "pyproject.toml":
        return parse_pyproject_text(text, path.name)
    if path.name == "package.json":
        return parse_package_json_text(text, path.name)
    return []


def find_dependencies(root: Path) -> list[Dependency]:
    """Find and parse every supported manifest under ``root``."""
    found: list[Dependency] = []
    seen: set[tuple[str, str]] = set()
    for name in ("requirements.txt", "pyproject.toml", "package.json"):
        for path in sorted(root.rglob(name)):
            if ".venv" in path.parts or "node_modules" in path.parts:
                continue
            for dep in parse_manifest(path):
                key = (dep.ecosystem, dep.name.lower())
                if key not in seen:
                    seen.add(key)
                    found.append(dep)
    return found
