"""
PhishGuard — Centralised configuration via pydantic-settings.

All secrets are loaded from environment variables (or a `.env` file).
No secret is ever hard-coded.
"""

from __future__ import annotations

from functools import lru_cache
from typing import Literal

from pydantic import field_validator
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    """Immutable, validated application settings."""

    model_config = SettingsConfigDict(
        env_file=".env",
        env_file_encoding="utf-8",
        case_sensitive=False,
        extra="ignore",
    )

    # ── Threat-Intelligence API Keys ──────────────────────────
    virustotal_api_key: str = ""
    urlscan_api_key: str = ""
    google_safe_browsing_api_key: str = ""
    phishtank_api_key: str = ""

    # ── Client API Security ───────────────────────────────────
    api_access_key: str = ""
    rate_limit_per_minute: int = 20
    trusted_self_urls: list[str] = [
        "https://moranresnick.github.io/phish_guard",
    ]

    @field_validator(
        "virustotal_api_key",
        "urlscan_api_key",
        "google_safe_browsing_api_key",
        "phishtank_api_key",
        "api_access_key",
        mode="before",
    )
    @classmethod
    def _strip_placeholder_keys(cls, value: str) -> str:
        if isinstance(value, str):
            cleaned = value.strip()
            if not cleaned or cleaned.startswith("your_"):
                return ""
            return cleaned
        return ""

    # ── Application behaviour ─────────────────────────────────
    log_level: Literal["DEBUG", "INFO", "WARNING", "ERROR", "CRITICAL"] = "INFO"
    api_timeout_seconds: int = 15
    sandbox_timeout_seconds: int = 60

    # ── Docker sandbox ────────────────────────────────────────
    sandbox_image_name: str = "phishguard-sandbox:latest"
    sandbox_cpu_limit: float = 0.5
    sandbox_memory_limit: str = "512m"
    sandbox_network: str = "phishguard-sandbox-net"

    # ── Server ────────────────────────────────────────────────
    host: str = "0.0.0.0"
    port: int = 8000


@lru_cache(maxsize=1)
def get_settings() -> Settings:
    """Return the singleton *Settings* instance (cached after first call)."""
    return Settings()
