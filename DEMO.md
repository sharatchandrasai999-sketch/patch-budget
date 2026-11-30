# Demo

No keys needed. The demo fetches a real CVE from NVD and scans the sample Python repo.

```bash
make install
make demo
```

Output, live on 2026-11-30:

```text
Fetching a real CVE from NVD...
Live CVE: CVE-2019-11324 severity HIGH CVSS 7.5 status Modified
The urllib3 library before 1.24.2 for Python mishandles certain cases where the desired set of CA certificates is different from the OS store of CA certificates, which results in SSL connections succeeding in situations where a verification failure is the correct outcome.
SCAN-FA1855EB  target data/samples/sample-python-repo
Candidates: 17  Confirmed reachable: 16  Filtered: 1
Fix cost estimate: $0.000322 (openai/gpt-oss-120b, prices checked 2026-11-30)
```

Scan the JS sample:

```bash
.venv/bin/patchbudget scan data/samples/sample-js-repo
```

Run the dashboard:

```bash
make frontend
make serve
```

Open http://127.0.0.1:8000 and press Scan.
