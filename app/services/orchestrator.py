"""
PhishGuard — Analysis orchestrator.

Coordinates the three phases:
    Phase 1 → Static threat-intel lookups  (parallel, fail-open)
    Phase 2 → Dynamic sandbox analysis     (only if Phase 1 is inconclusive)
    Phase 3 → Heuristic decision engine    (runs on Phase 2 output)

Design principles:
-   Fail-open per provider, fail-closed overall: if a single TI API
    errors out the pipeline continues; if ALL providers error AND
    the sandbox fails the verdict is "Suspicious" (not "Safe").
-   Fast-path: if any Phase 1 provider returns a definitive positive
    the URL is immediately marked "Phishing" and the sandbox is never
    spun up (saves time and risk).
"""

from __future__ import annotations

import asyncio
import logging
from urllib.parse import urlparse

from app.config import get_settings
from app.models.schemas import (
    AnalysisPhase,
    AnalyzeURLResponse,
    DynamicAnalysisResult,
    HeuristicFlag,
    ThreatIntelResult,
    Verdict,
)
from app.services.static_analysis import (
    google_safebrowsing,
    phishtank,
    urlscan,
    virustotal,
)
from app.services.dynamic_analysis.sandbox import run_sandbox_analysis
from app.services.decision_engine.heuristics import evaluate as run_heuristics

logger = logging.getLogger(__name__)


def _is_trusted_self_url(url: str) -> bool:
    """Return True if *url* matches one of PhishGuard's own official app URLs."""
    parsed = urlparse(url)
    host = (parsed.hostname or "").lower()
    path = parsed.path or "/"

    for trusted in get_settings().trusted_self_urls:
        tp = urlparse(trusted)
        t_host = (tp.hostname or "").lower()
        t_path = (tp.path or "/").rstrip("/")
        if parsed.scheme.lower() == tp.scheme.lower() and host == t_host:
            if not t_path or path == t_path or path.startswith(t_path + "/"):
                return True
    return False


async def analyse_url(url: str) -> AnalyzeURLResponse:
    """Full 3-phase analysis pipeline. Returns a complete response model."""

    # Fast-path: PhishGuard's own official website/app URL
    if _is_trusted_self_url(url):
        logger.info("URL matches trusted PhishGuard self-URL: %s", url)
        return AnalyzeURLResponse(
            submitted_url=url,
            verdict=Verdict.SAFE,
            confidence=1.0,
            decided_in_phase=AnalysisPhase.STATIC,
            threat_intel=[
                ThreatIntelResult(
                    provider="phishguard_self",
                    malicious=False,
                    score=0.0,
                    raw={"detail": "Verified official PhishGuard app URL."},
                )
            ],
        )

    # ═══════════════════════════════════════════════════════════
    #  PHASE 1 — Static Threat Intelligence
    # ═══════════════════════════════════════════════════════════
    logger.info("Phase 1: querying threat intelligence for %s", url)

    ti_results: list[ThreatIntelResult] = await asyncio.gather(
        virustotal.check_url(url),
        urlscan.check_url(url),
        google_safebrowsing.check_url(url),
        phishtank.check_url(url),
    )

    # Fast-path: any provider definitively says malicious → Phishing
    definitive_hits = [r for r in ti_results if r.malicious is True]
    if definitive_hits:
        # Confidence = proportion of providers that agreed
        providers_with_opinion = [r for r in ti_results if r.malicious is not None]
        confidence = len(definitive_hits) / max(len(providers_with_opinion), 1)

        logger.warning(
            "Phase 1 FAST-PATH: %d provider(s) flagged %s as malicious.",
            len(definitive_hits),
            url,
        )
        return AnalyzeURLResponse(
            submitted_url=url,
            verdict=Verdict.PHISHING,
            confidence=round(min(confidence, 0.99), 2),
            decided_in_phase=AnalysisPhase.STATIC,
            threat_intel=ti_results,
        )

    # If every provider that responded said "clean" → Safe
    providers_with_opinion = [r for r in ti_results if r.malicious is not None]
    all_clean = (
        len(providers_with_opinion) >= 2
        and all(r.malicious is False for r in providers_with_opinion)
    )
    if all_clean:
        logger.info("Phase 1: all responding providers say %s is clean.", url)
        return AnalyzeURLResponse(
            submitted_url=url,
            verdict=Verdict.SAFE,
            confidence=0.80,
            decided_in_phase=AnalysisPhase.STATIC,
            threat_intel=ti_results,
        )

    # ═══════════════════════════════════════════════════════════
    #  PHASE 2 — Dynamic Sandbox Analysis
    # ═══════════════════════════════════════════════════════════
    logger.info("Phase 2: launching sandbox analysis for %s", url)

    dynamic_result: DynamicAnalysisResult = await run_sandbox_analysis(url)

    if not dynamic_result.sandbox_executed:
        logger.warning(
            "Phase 2 sandbox did not execute (%s). Failing closed as Suspicious.",
            dynamic_result.error,
        )
        return AnalyzeURLResponse(
            submitted_url=url,
            verdict=Verdict.SUSPICIOUS,
            confidence=0.50,
            decided_in_phase=AnalysisPhase.DYNAMIC,
            threat_intel=ti_results,
            dynamic=dynamic_result,
            heuristic_flags=[
                HeuristicFlag(
                    rule="sandbox_unavailable",
                    description=(
                        dynamic_result.error
                        or "Dynamic sandbox analysis could not run; URL unverified."
                    ),
                    severity="medium",
                )
            ],
        )

    # ═══════════════════════════════════════════════════════════
    #  PHASE 3 — Heuristic Decision Engine
    # ═══════════════════════════════════════════════════════════
    logger.info("Phase 3: running heuristic engine on sandbox output.")

    verdict, confidence, flags = run_heuristics(dynamic_result, submitted_url=url)

    return AnalyzeURLResponse(
        submitted_url=url,
        verdict=verdict,
        confidence=confidence,
        decided_in_phase=AnalysisPhase.HEURISTIC,
        threat_intel=ti_results,
        dynamic=dynamic_result,
        heuristic_flags=flags,
    )
