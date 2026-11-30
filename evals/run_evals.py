"""Run the PatchBudget evals. Prints measured numbers only.

Version cases check the range matcher. Reachability cases check
the AST scan on the two sample repos. The false positive filter
rate is the share of unreached cases the scan correctly filtered.
"""

from __future__ import annotations

import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from patchbudget.reachability import analyse_package
from patchbudget.schemas import Reachability
from patchbudget.versions import version_in_range


def main() -> int:
    """Run all cases and print the measured result."""
    root = Path(__file__).resolve().parents[1]
    loaded = json.loads((root / "evals" / "cases.json").read_text(encoding="utf-8"))
    cases = loaded["cases"] if isinstance(loaded, dict) else loaded
    correct = 0
    filtered_total = 0
    filtered_correct = 0
    for case in cases:
        if case.get("kind") == "reachability":
            reach, _ = analyse_package(root / "data" / "samples" / case["sample"], case["package"])
            if case["expect"] == "reachable":
                ok = reach == Reachability.CONFIRMED_REACHABLE
            else:
                filtered_total += 1
                ok = reach in (Reachability.IMPORTED_ONLY, Reachability.NOT_IMPORTED)
                filtered_correct += int(ok)
        else:
            vulnerable = version_in_range(case["version"], case["range"])
            ok = vulnerable == (case["expect"] == "vulnerable")
        correct += int(ok)
        print(f"{case['id']}: {'PASS' if ok else 'FAIL'} (expected {case['expect']})")
    total = len(cases)
    rate = filtered_correct / filtered_total if filtered_total else 0.0
    print(f"cases: {total}")
    print(f"correct: {correct}")
    print(f"accuracy: {100.0 * correct / total:.1f}%")
    print(f"false-positive filter rate: {filtered_correct}/{filtered_total} ({100.0 * rate:.1f}%)")
    return 0 if correct == total else 1


if __name__ == "__main__":
    raise SystemExit(main())
