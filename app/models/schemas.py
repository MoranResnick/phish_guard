"""
PhishGuard — Pydantic schemas for API request / response models.

Every piece of data that enters or leaves the system is validated here.
"""

from __future__ import annotations

import uuid
from datetime import datetime
from enum import Enum
from typing import Any

from pydantic import BaseModel, Field, HttpUrl


# ── Enumerations ──────────────────────────────────────────────


class Verdict(str, Enum):
    """Final classification for an analysed URL."""

    SAFE = "Safe"
    SUSPICIOUS = "Suspicious"
    PHISHING = "Phishing"


class AnalysisPhase(str, Enum):
    """Which phase produced the verdict."""

    STATIC = "static_api_check"
    DYNAMIC = "dynamic_sandbox"
    HEURISTIC = "heuristic_engine"


# ── Request ───────────────────────────────────────────────────


class AnalyzeURLRequest(BaseModel):
    """Payload sent by the caller to the /analyze-url endpoint."""

    url: HttpUrl = Field(
        ...,
        description="The suspicious URL to analyse.",
        examples=["https://bit.ly/3xFake"],
    )
    callback_url: HttpUrl | None = Field(
        default=None,
        description="Optional webhook to POST the result to when analysis completes.",
    )


# ── Sub-models for the response ──────────────────────────────


class ThreatIntelResult(BaseModel):
    """Result returned by a single threat-intelligence provider."""

    provider: str
    malicious: bool | None = None
    score: float | None = None
    raw: dict[str, Any] = Field(default_factory=dict)
    error: str | None = None


class SSLInfo(BaseModel):
    """SSL certificate details extracted during dynamic analysis."""

    issuer: str | None = None
    subject: str | None = None
    valid_from: datetime | None = None
    valid_to: datetime | None = None
    is_valid: bool | None = None
    organization: str | None = None
    age_days: int | None = None


class WHOISInfo(BaseModel):
    """WHOIS domain registration data."""

    registrar: str | None = None
    creation_date: datetime | None = None
    expiration_date: datetime | None = None
    domain_age_days: int | None = None
    registrant_country: str | None = None


class DynamicAnalysisResult(BaseModel):
    """Data extracted from the sandboxed browser session (Phase 2)."""

    sandbox_executed: bool = False
    error: str | None = None
    final_url: str | None = None
    redirect_chain: list[str] = Field(default_factory=list)
    page_title: str | None = None
    html_snippet: str | None = Field(
        default=None,
        description="First 10 000 chars of the page HTML (truncated for safety).",
    )
    screenshot_path: str | None = None
    screenshot_base64: str | None = None
    ssl: SSLInfo | None = None
    whois: WHOISInfo | None = None


class HeuristicFlag(BaseModel):
    """A single heuristic signal from the decision engine."""

    rule: str
    description: str
    severity: Literal["low", "medium", "high", "critical"]  # noqa: F821
    matched_value: str | None = None


from typing import Literal  # noqa: E402  (placed here to keep HeuristicFlag clean)


# ── Response ──────────────────────────────────────────────────


class AnalyzeURLResponse(BaseModel):
    """Full analysis report returned by the /analyze-url endpoint."""

    request_id: str = Field(default_factory=lambda: str(uuid.uuid4()))
    submitted_url: str
    verdict: Verdict
    confidence: float = Field(
        ...,
        ge=0.0,
        le=1.0,
        description="0.0 = no confidence, 1.0 = absolute certainty.",
    )
    decided_in_phase: AnalysisPhase
    threat_intel: list[ThreatIntelResult] = Field(default_factory=list)
    dynamic: DynamicAnalysisResult | None = None
    heuristic_flags: list[HeuristicFlag] = Field(default_factory=list)
    analysed_at: datetime = Field(default_factory=datetime.utcnow)
