"""
PhishGuard — API routes.

All endpoints are defined here and mounted by ``main.py``.
"""

from __future__ import annotations

import logging
import secrets
import time
from collections import defaultdict, deque

from fastapi import APIRouter, Depends, Header, HTTPException, Request, status

from app.config import get_settings
from app.models.schemas import AnalyzeURLRequest, AnalyzeURLResponse
from app.services.orchestrator import analyse_url
from app.utils.url_utils import URLValidationError, validate_and_normalise

logger = logging.getLogger(__name__)

router = APIRouter(prefix="/api/v1", tags=["analysis"])

_RATE_WINDOW_SECONDS = 60.0
_REQUEST_LOG: dict[str, deque[float]] = defaultdict(deque)


def verify_api_key(x_api_key: str | None = Header(default=None, alias="X-API-Key")) -> None:
    """Require a valid X-API-Key header when API_ACCESS_KEY is configured."""
    expected = get_settings().api_access_key
    if not expected:
        return
    if not x_api_key or not secrets.compare_digest(x_api_key, expected):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid or missing X-API-Key header.",
        )


def enforce_rate_limit(request: Request) -> None:
    """Apply a per-IP sliding-window rate limit on analysis requests."""
    limit = get_settings().rate_limit_per_minute
    if limit <= 0:
        return

    client_ip = request.client.host if request.client else "unknown"
    now = time.monotonic()
    bucket = _REQUEST_LOG[client_ip]

    while bucket and now - bucket[0] > _RATE_WINDOW_SECONDS:
        bucket.popleft()

    if len(bucket) >= limit:
        raise HTTPException(
            status_code=status.HTTP_429_TOO_MANY_REQUESTS,
            detail=f"Rate limit exceeded ({limit} requests/minute). Try again shortly.",
        )

    bucket.append(now)


@router.post(
    "/analyze-url",
    response_model=AnalyzeURLResponse,
    status_code=status.HTTP_200_OK,
    summary="Analyse a URL for phishing / spam indicators",
    dependencies=[Depends(verify_api_key), Depends(enforce_rate_limit)],
    responses={
        401: {"description": "Invalid or missing API key"},
        422: {"description": "Invalid URL or blocked scheme"},
        429: {"description": "Rate limit exceeded"},
        500: {"description": "Internal analysis error"},
    },
)
async def analyze_url_endpoint(body: AnalyzeURLRequest) -> AnalyzeURLResponse:
    """
    Accepts a URL, runs the 3-phase analysis pipeline, and returns a
    structured verdict (Safe / Suspicious / Phishing) with confidence
    score and evidence.
    """
    raw_url = str(body.url)

    # ── Input validation & SSRF protection ────────────────────
    try:
        clean_url = validate_and_normalise(raw_url)
    except URLValidationError as exc:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
            detail=str(exc),
        )

    logger.info("Received analysis request for: %s", clean_url)

    try:
        result = await analyse_url(clean_url)
    except Exception:
        logger.exception("Unhandled error during analysis of %s", clean_url)
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail="Analysis failed. See server logs for details.",
        )

    return result


@router.get("/health", summary="Health check")
async def health() -> dict[str, str]:
    return {"status": "ok", "service": "phishguard"}
