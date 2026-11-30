# Sample Python repo (synthetic)

A tiny repo made only to show the scan working. urllib3 1.24.1 is
called in app.py, so its CVE is confirmed reachable. PyYAML 5.3.1
is imported in unused.py but never called, so its CVE must be
filtered out as a false positive.
