"""PyYAML is imported here but never called. Its CVE is a candidate,
not a confirmed finding, and the scan must filter it out.
"""

import yaml  # noqa: F401  # imported on purpose, never called: the filter test


def nothing():
    """This function never touches yaml."""
    return "idle"
