"""
PhishGuard — URLScan.io API client.

Docs: https://urlscan.io/docs/api/

Workflow:
1.  POST /api/v1/scan to submit the URL (visibility=unlisted for OPSEC).
2.  Poll GET /api/v1/result/<uuid> until the scan finishes.
3.  Read the verdict from the response.

Security notes
-   The scan runs on URLScan's infra, not yours.
-   Visibility is set to *unlisted* so the URL isn't indexed publicly.
"""

from __future__ import annotations

import asyncio
import logging
from typing import Any

import aiohttp

from app.config import get_settings
from app.models.schemas import ThreatIntelResult

logger = logging.getLogger(__name__)

_URLSCAN_BASE = "https://urlscan.io/api/v1"
_POLL_INTERVAL = 3  # seconds between result polls
_MAX_POLLS = 10     # give up after ~30 s


async def check_url(url: str) -> ThreatIntelResult:
    """Submit *url* to urlscan.io, poll for the result, and return a verdict."""
    settings = get_settings()
    api_key = settings.urlscan_api_key

    if not api_key:
        return ThreatIntelResult(
            provider="urlscan",
            error="API key not configured.",
        )

    headers = {
        "API-Key": api_key,
        "Content-Type": "application/json",
    }

    submit_payload = {
        "url": url,
        "visibility": "unlisted",
    }

    try:
        timeout = aiohttp.ClientTimeout(total=settings.api_timeout_seconds)
        async with aiohttp.ClientSession(timeout=timeout) as session:
            # ── Step 1: Submit ────────────────────────────────
            async with session.post(
                f"{_URLSCAN_BASE}/scan",
                json=submit_payload,
                headers=headers,
            ) as resp:
                if resp.status not in (200, 201):
                    body = await resp.text()
                    return ThreatIntelResult(
                        provider="urlscan",
                        error=f"Submit failed — HTTP {resp.status}: {body[:300]}",
                    )
                submit_data: dict[str, Any] = await resp.json()

            scan_uuid = submit_data.get("uuid")
            result_url = f"{_URLSCAN_BASE}/result/{scan_uuid}/"

            if not scan_uuid:
                return ThreatIntelResult(
                    provider="urlscan",
                    error="No UUID in submit response.",
                    raw=submit_data,
                )

            # ── Step 2: Poll for results ──────────────────────
            for _ in range(_MAX_POLLS):
                await asyncio.sleep(_POLL_INTERVAL)
                async with session.get(result_url, headers=headers) as res:
                    if res.status == 404:
                        continue  # scan still processing
                    if res.status != 200:
                        continue
                    result_data: dict[str, Any] = await res.json()
                    break
            else:
                return ThreatIntelResult(
                    provider="urlscan",
                    malicious=None,
                    error="Scan timed out waiting for result.",
                )

        # ── Step 3: Extract verdict ──────────────────────────
        verdicts = result_data.get("verdicts", {}).get("overall", {})
        is_malicious = verdicts.get("malicious", False)
        score_val = verdicts.get("score", 0)

        # Normalise score to 0–1
        normalised_score = min(max(score_val / 100, 0.0), 1.0)

        return ThreatIntelResult(
            provider="urlscan",
            malicious=is_malicious,
            score=round(normalised_score, 4),
            raw={
                "verdicts": result_data.get("verdicts", {}),
                "page": result_data.get("page", {}),
            },
        )

    except Exception as exc:
        logger.exception("URLScan request failed")
        return ThreatIntelResult(provider="urlscan", error=str(exc))
