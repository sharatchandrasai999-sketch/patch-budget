"""Settings for PatchBudget. All values come from the environment, with safe defaults."""

from __future__ import annotations

from pathlib import Path

from pydantic_settings import BaseSettings


class Settings(BaseSettings):
    """Runtime settings. No secret is ever given a default value."""

    database_path: Path = Path("data/patchbudget.db")
    nvd_api_key: str | None = None
    github_token: str | None = None
    nvd_base_url: str = "https://services.nvd.nist.gov/rest/json/cves/2.0"
    osv_base_url: str = "https://api.osv.dev/v1"
    github_base_url: str = "https://api.github.com"
    price_table_path: Path = Path("data/prices/prices.json")
    cache_dir: Path = Path("data/cache")
    # NVD without a key allows 5 requests per rolling 30 seconds.
    nvd_min_interval_seconds: float = 6.0

    model_config = {"env_prefix": "PATCHBUDGET_"}


def get_settings() -> Settings:
    """Return the settings for this run."""
    return Settings()
