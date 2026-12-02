"""
PhishGuard — PhishTank API client.

Docs: https://phishtank.org/developer_info.php

Security notes
-   We only send the URL string; PhishTank checks it against their DB.
"""

from __future__ import annotations

import logging
from typing import Any

import aiohttp

from app.config import get_settings
from app.models.schemas import ThreatIntelResult

logger = logging.getLogger(__name__)

_PHISHTANK_ENDPOINT = "https://checkurl.phishtank.com/checkurl/"


async def check_url(url: str) -> ThreatIntelResult:
    """Check *url* against the PhishTank database."""
    settings = get_settings()
    api_key = settings.phishtank_api_key

    if not api_key:
        return ThreatIntelResult(
            provider="phishtank",
            error="API key not configured.",
        )

    form_data = {
        "url": url,
        "format": "json",
        "app_key": api_key,
    }

    try:
        timeout = aiohttp.ClientTimeout(total=settings.api_timeout_seconds)
        async with aiohttp.ClientSession(timeout=timeout) as session:
            async with session.post(
                _PHISHTANK_ENDPOINT, data=form_data
            ) as resp:
                if resp.status != 200:
                    body = await resp.text()
                    return ThreatIntelResult(
                        provider="phishtank",
                        error=f"HTTP {resp.status}: {body[:300]}",
                    )
                data: dict[str, Any] = await resp.json()

        results = data.get("results", {})
        in_database = results.get("in_database", False)
        is_phish = results.get("valid", False)  # "valid" = confirmed phish

        return ThreatIntelResult(
            provider="phishtank",
            malicious=is_phish if in_database else None,
            score=1.0 if is_phish else 0.0,
            raw=results,
        )

    except Exception as exc:
        logger.exception("PhishTank request failed")
        return ThreatIntelResult(provider="phishtank", error=str(exc))
