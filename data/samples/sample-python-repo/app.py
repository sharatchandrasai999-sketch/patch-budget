"""Sample app. The urllib3 call below is real and reachable."""

import requests
import urllib3


def fetch(url):
    """Fetch a URL with urllib3, the reached vulnerable package."""
    http = urllib3.PoolManager()
    response = http.request("GET", url)
    return response.status


def check(url):
    """A second reached call, through requests."""
    return requests.get(url, timeout=10).status_code
