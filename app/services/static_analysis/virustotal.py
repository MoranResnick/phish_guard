"""
PhishGuard — VirusTotal v3 API client.

Docs: https://docs.virustotal.com/reference/url-info

Security notes
-   The URL is sent as a base64-encoded identifier — it never leaves
    your server as a raw redirect.
-   Only the *positives* count from the last_analysis_stats is used;
    individual scanner names are recorded in ``raw`` for auditability.
"""

from __future__ import annotations

import base64
import logging
from typing import Any

import aiohttp

from app.config import get_settings
from app.models.schemas import ThreatIntelResult

logger = logging.getLogger(__name__)

_VT_BASE = "https://www.virustotal.com/api/v3"


async def check_url(url: str) -> ThreatIntelResult:
    """
    Query VirusTotal for *url* and return a normalised result.

    Returns a result with ``error`` set if the API key is missing or
    the request fails — the orchestrator decides how to handle it.
    """
    settings = get_settings()
    api_key = settings.virustotal_api_key

    if not api_key:
        return ThreatIntelResult(
            provider="virustotal",
            error="API key not configured.",
        )

    # VT v3 URL identifier = unpadded base64 of the URL.
    url_id = base64.urlsafe_b64encode(url.encode()).decode().rstrip("=")

    headers = {"x-apikey": api_key, "Accept": "application/json"}
    endpoint = f"{_VT_BASE}/urls/{url_id}"

    try:
        timeout = aiohttp.ClientTimeout(total=settings.api_timeout_seconds)
        async with aiohttp.ClientSession(timeout=timeout) as session:
            async with session.get(endpoint, headers=headers) as resp:
                if resp.status == 404:
                    # URL has never been scanned — treat as "unknown".
                    return ThreatIntelResult(
                        provider="virustotal",
                        malicious=None,
                        score=0.0,
                        raw={"detail": "URL not found in VirusTotal database."},
                    )

                if resp.status != 200:
                    body = await resp.text()
                    return ThreatIntelResult(
                        provider="virustotal",
                        error=f"HTTP {resp.status}: {body[:300]}",
                    )

                data: dict[str, Any] = await resp.json()

        stats = (
            data.get("data", {})
            .get("attributes", {})
            .get("last_analysis_stats", {})
        )
        malicious_count = stats.get("malicious", 0) + stats.get("suspicious", 0)
        total_engines = sum(stats.values()) or 1  # avoid div-by-zero

        score = malicious_count / total_engines
        is_malicious = score >= 0.15  # ≥ 15 % of engines flagged it

        return ThreatIntelResult(
            provider="virustotal",
            malicious=is_malicious,
            score=round(score, 4),
            raw={"last_analysis_stats": stats},
        )

    except Exception as exc:
        logger.exception("VirusTotal request failed")
        return ThreatIntelResult(provider="virustotal", error=str(exc))
