"""AST reachability analysis, written from scratch for this project.

A CVE match alone is a candidate. This module reads the repo's own
code and asks: is the vulnerable package imported, and is any of its
code actually called? Only a reached call is CONFIRMED_REACHABLE.
An import with no call is IMPORTED_ONLY. No import at all is
NOT_IMPORTED. Both of the last two are filtered out of the confirmed
list, and the scan counts them as false positives filtered.

Python uses the stdlib ``ast`` module. JavaScript uses import and
require scans plus call-site matching, which is the honest level of
analysis for a dynamic language without a full type checker.
"""

from __future__ import annotations

import ast
import re
from pathlib import Path

from .schemas import Reachability

# Symbols whose use proves a package is doing work, per package.
# The generic rule below also counts any attribute call on the
# imported name, so this table only adds well known entry points.
KNOWN_SYMBOLS: dict[str, list[str]] = {
    "urllib3": ["PoolManager", "ProxyManager", "request", "urlopen", "HTTPConnectionPool"],
    "requests": ["get", "post", "put", "delete", "request", "Session"],
    "pyyaml": ["load", "safe_load", "load_all", "dump"],
    "yaml": ["load", "safe_load", "load_all"],
    "lodash": ["merge", "cloneDeep", "template", "get", "set"],
    "axios": ["get", "post", "request", "create"],
    "qs": ["parse", "stringify"],
    "debug": ["debug"],
}


MODULE_ALIASES: dict[str, str] = {"pyyaml": "yaml", "pillow": "PIL", "scikit-learn": "sklearn"}


def _python_file_reachability(path: Path, package: str) -> tuple[bool, bool, list[str]]:
    """Return (imported, called, evidence) for one Python file."""
    try:
        tree = ast.parse(path.read_text(encoding="utf-8", errors="ignore"))
    except SyntaxError:
        return False, False, []
    base = MODULE_ALIASES.get(package.lower(), package.replace("-", "_"))
    aliases: set[str] = set()
    imported = False
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for item in node.names:
                if item.name == base or item.name.startswith(base + "."):
                    imported = True
                    aliases.add(item.asname or item.name.split(".")[0])
        elif (
            isinstance(node, ast.ImportFrom)
            and node.module
            and (node.module == base or node.module.startswith(base + "."))
        ):
            imported = True
            for item in node.names:
                aliases.add(item.asname or item.name)
    if not imported:
        return False, False, []
    evidence: list[str] = [f"imported in {path.name}"]
    called = False
    symbols = KNOWN_SYMBOLS.get(base, []) + KNOWN_SYMBOLS.get(package, [])
    for node in ast.walk(tree):
        if isinstance(node, ast.Call):
            func = node.func
            name = ""
            if isinstance(func, ast.Attribute):
                name = func.attr
                value = func.value
                if isinstance(value, ast.Name) and value.id in aliases:
                    called = True
                    evidence.append(f"call to {value.id}.{name} in {path.name}:{node.lineno}")
            elif isinstance(func, ast.Name) and func.id in aliases:
                called = True
                evidence.append(f"call to {func.id} in {path.name}:{node.lineno}")
            if name and name in symbols:
                called = True
    return imported, called, evidence


_JS_IMPORT = re.compile(r"""(?:import\s+[^;]*?from\s+['"]([^'"]+)['"]|require\(\s*['"]([^'"]+)['"]\s*\))""")
_JS_CALL = re.compile(r"(\w+)\s*\.\s*(\w+)\s*\(")


def _js_file_reachability(path: Path, package: str) -> tuple[bool, bool, list[str]]:
    """Return (imported, called, evidence) for one JavaScript file."""
    text = path.read_text(encoding="utf-8", errors="ignore")
    aliases: set[str] = set()
    imported = False
    for match in _JS_IMPORT.finditer(text):
        module = match.group(1) or match.group(2) or ""
        if module == package or module.startswith(package + "/"):
            imported = True
            aliases.add(package)
            # Default import name: the word before "from".
            head = text[: match.start()]
            name_match = re.findall(r"import\s+(\w+)", head[-120:])
            if name_match:
                aliases.add(name_match[-1])
    if not imported:
        return False, False, []
    evidence = [f"imported in {path.name}"]
    called = False
    symbols = KNOWN_SYMBOLS.get(package, [])
    for match in _JS_CALL.finditer(text):
        receiver, attr = match.group(1), match.group(2)
        if receiver in aliases or attr in symbols:
            called = True
            evidence.append(f"call to {receiver}.{attr} in {path.name}")
            break
    # A bare identifier call such as parse(...) after a named import.
    if not called:
        for symbol in symbols:
            if re.search(rf"\b{re.escape(symbol)}\s*\(", text):
                called = True
                evidence.append(f"call to {symbol} in {path.name}")
                break
    return imported, called, evidence


def analyse_package(root: Path, package: str) -> tuple[Reachability, list[str]]:
    """Analyse one package across a whole repo tree."""
    py_files = [p for p in root.rglob("*.py") if ".venv" not in p.parts]
    js_files = [p for p in root.rglob("*.js") if "node_modules" not in p.parts]
    js_files += [p for p in root.rglob("*.ts") if "node_modules" not in p.parts]
    imported_any = False
    called_any = False
    evidence: list[str] = []
    for path in py_files:
        imported, called, ev = _python_file_reachability(path, package)
        imported_any = imported_any or imported
        called_any = called_any or called
        evidence.extend(ev)
    for path in js_files:
        imported, called, ev = _js_file_reachability(path, package)
        imported_any = imported_any or imported
        called_any = called_any or called
        evidence.extend(ev)
    if called_any:
        return Reachability.CONFIRMED_REACHABLE, evidence
    if imported_any:
        return Reachability.IMPORTED_ONLY, evidence
    return Reachability.NOT_IMPORTED, evidence
