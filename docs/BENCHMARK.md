# Benchmark

Every number here was measured on 2026-11-30 in this repo. Nothing is estimated.

## Evals

Command:

```bash
.venv/bin/python evals/run_evals.py
```

Result:

```text
cases: 20
correct: 20
accuracy: 100.0%
false-positive filter rate: 4/4 (100.0%)
```

The 20 cases are in `evals/cases.json`. They cover version range edges (bounds, exact pins, compatible releases, OR ranges), reached versus unreached packages in both sample repos, a package the repo never mentions, and a patched version already installed. The false-positive filter rate is the share of unreached cases the scan correctly filtered: 4 of 4.

## Live demo

Command:

```bash
.venv/bin/patchbudget demo
```

Result, live against NVD and OSV on 2026-11-30:

```text
Live CVE: CVE-2019-11324 severity HIGH CVSS 7.5 status Modified
Candidates: 17  Confirmed reachable: 16  Filtered: 1
Fix cost estimate: $0.000322 (openai/gpt-oss-120b, prices checked 2026-11-30)
```

The sample Python repo has 3 dependencies. urllib3 1.24.1 and requests 2.31.0 are called, so their CVEs are confirmed. PyYAML 5.3.1 is imported but never called, so its CVE is the 1 filtered finding. Two fix drafts were produced: urllib3 to 2.8.0 and requests to 2.33.0, the highest patched versions across their confirmed CVEs.

## Tests

Command:

```bash
.venv/bin/python -m pytest -q
```

Result: 22 passed.

Coverage: version matching (5 tests), reachability (5), NVD parsing and cost (6), manifest parsing, store, and API (5), scan deduplication (1).

## What is not claimed

No ROI percentage is claimed. The only rates in this repo are the eval accuracy and the false-positive filter rate above, both measured on the 20-case eval set. A larger, real-world repo set would give a different filter rate, and that would need to be measured before it is stated.
