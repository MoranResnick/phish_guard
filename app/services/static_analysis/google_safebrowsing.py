"""
PhishGuard — Google Safe Browsing Lookup API v4 client.

Docs: https://developers.google.com/safe-browsing/v4/lookup-api

Security notes
-   We only send URL hashes / full URLs to Google's API; the lookup
    never visits the page.
"""

from __future__ import annotations

import logging
from typing import Any

import aiohttp

from app.config import get_settings
from app.models.schemas import ThreatIntelResult

logger = logging.getLogger(__name__)

_GSB_ENDPOINT = (
    "https://safebrowsing.googleapis.com/v4/threatMatches:find"
)


async def check_url(url: str) -> ThreatIntelResult:
    """Check *url* against Google Safe Browsing and return a normalised result."""
    settings = get_settings()
    api_key = settings.google_safe_browsing_api_key

    if not api_key:
        return ThreatIntelResult(
            provider="google_safe_browsing",
            error="API key not configured.",
        )

    payload: dict[str, Any] = {
        "client": {
            "clientId": "phishguard",
            "clientVersion": "1.0.0",
        },
        "threatInfo": {
            "threatTypes": [
                "MALWARE",
                "SOCIAL_ENGINEERING",
                "UNWANTED_SOFTWARE",
                "POTENTIALLY_HARMFUL_APPLICATION",
            ],
            "platformTypes": ["ANY_PLATFORM"],
            "threatEntryTypes": ["URL"],
            "threatEntries": [{"url": url}],
        },
    }

    try:
        timeout = aiohttp.ClientTimeout(total=settings.api_timeout_seconds)
        async with aiohttp.ClientSession(timeout=timeout) as session:
            async with session.post(
                _GSB_ENDPOINT,
                json=payload,
                params={"key": api_key},
            ) as resp:
                if resp.status != 200:
                    body = await resp.text()
                    return ThreatIntelResult(
                        provider="google_safe_browsing",
                        error=f"HTTP {resp.status}: {body[:300]}",
                    )
                data: dict[str, Any] = await resp.json()

        matches = data.get("matches", [])
        is_malicious = len(matches) > 0

        return ThreatIntelResult(
            provider="google_safe_browsing",
            malicious=is_malicious,
            score=1.0 if is_malicious else 0.0,
            raw={"matches": matches},
        )

    except Exception as exc:
        logger.exception("Google Safe Browsing request failed")
        return ThreatIntelResult(provider="google_safe_browsing", error=str(exc))
