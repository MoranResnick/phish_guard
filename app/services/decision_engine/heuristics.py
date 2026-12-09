"""
PhishGuard — Heuristic decision engine (Phase 3).

Runs a battery of rules over the dynamic analysis output and produces
a verdict + confidence score.

Adding a new rule
-   Write a function ``_check_<name>(data, flags) -> None`` that appends
    zero or more ``HeuristicFlag`` objects to *flags*.
-   Register it in ``_ALL_CHECKS``.
"""

from __future__ import annotations

import logging
import re

import Levenshtein

from app.models.schemas import (
    DynamicAnalysisResult,
    HeuristicFlag,
    Verdict,
)
from app.utils.url_utils import extract_domain_parts

logger = logging.getLogger(__name__)

# ── Well-known brands targeted by phishing ────────────────────
_BRAND_DOMAINS: dict[str, list[str]] = {
    "paypal": ["paypal.com"],
    "apple": ["apple.com", "icloud.com"],
    "google": ["google.com", "gmail.com", "accounts.google.com"],
    "microsoft": ["microsoft.com", "live.com", "outlook.com"],
    "amazon": ["amazon.com", "aws.amazon.com"],
    "facebook": ["facebook.com", "fb.com"],
    "netflix": ["netflix.com"],
    "binance": ["binance.com"],
    "coinbase": ["coinbase.com"],
    "chase": ["chase.com"],
    "wellsfargo": ["wellsfargo.com"],
    "bankofamerica": ["bankofamerica.com"],
    "gov": ["gov.il"],
    "leumi": ["leumi.co.il"],
    "hapoalim": ["bankhapoalim.co.il"],
    "israelpost": ["israelpost.co.il"],
}

_SUSPICIOUS_TLDS = frozenset({
    "cc", "xyz", "tk", "ml", "ga", "cf", "top", "click", "icu", "buzz", "gq",
})

_DECEPTIVE_PATH_RE = re.compile(
    r"(co\.ill?|gov\.il|com\.|paypal|appleid|verify|secure-login)",
    re.IGNORECASE,
)

# ── Suspicious keywords commonly found in phishing pages ──────
_SUSPICIOUS_KEYWORDS = re.compile(
    r"(verify.your.account|confirm.identity|update.payment|"
    r"suspended|unusual.activity|login.immediately|"
    r"reset.your.password|expire[sd]?|urgent|"
    r"wallet.connect|seed.phrase|private.key)",
    re.IGNORECASE,
)


def evaluate(
    data: DynamicAnalysisResult,
    submitted_url: str | None = None,
) -> tuple[Verdict, float, list[HeuristicFlag]]:
    """
    Run all heuristic checks and return ``(verdict, confidence, flags)``.

    Confidence is in [0.0, 1.0].
    """
    flags: list[HeuristicFlag] = []

    for check_fn in _ALL_CHECKS:
        try:
            check_fn(data, flags, submitted_url)
        except Exception:
            logger.exception("Heuristic check %s raised", check_fn.__name__)

    # ── Score aggregation ─────────────────────────────────────
    severity_weights = {"low": 1, "medium": 3, "high": 6, "critical": 10}
    total = sum(severity_weights.get(f.severity, 0) for f in flags)

    if total == 0:
        return Verdict.SAFE, 0.95, flags
    elif total <= 4:
        return Verdict.SUSPICIOUS, round(min(0.4 + total * 0.1, 0.75), 2), flags
    else:
        confidence = round(min(0.6 + total * 0.04, 0.99), 2)
        return Verdict.PHISHING, confidence, flags


# ══════════════════════════════════════════════════════════════
#  Individual heuristic checks
# ══════════════════════════════════════════════════════════════


def _check_unreachable_page(
    data: DynamicAnalysisResult,
    flags: list[HeuristicFlag],
    submitted_url: str | None = None,
) -> None:
    """Fail closed if the sandbox could not load the page."""
    if not data.final_url:
        flags.append(
            HeuristicFlag(
                rule="page_unreachable",
                description="The page could not be loaded in the sandbox (DNS/connection error); safety is unverified.",
                severity="medium",
                matched_value=submitted_url,
            )
        )


def _check_typosquatting(
    data: DynamicAnalysisResult,
    flags: list[HeuristicFlag],
    submitted_url: str | None = None,
) -> None:
    """Flag domains that are edit-distance-close to a known brand."""
    target_url = data.final_url or submitted_url
    if not target_url:
        return

    parts = extract_domain_parts(target_url)
    domain = (parts["domain"] or "").lower()
    registered_domain = parts["registered_domain"] or domain

    for brand, legit_domains in _BRAND_DOMAINS.items():
        legit_bare = [extract_domain_parts(d)["domain"] or "" for d in legit_domains]
        if domain in legit_bare:
            continue  # exact match → legitimate
        for legit in legit_bare:
            if len(legit) < 4:
                continue  # skip very short brand names (e.g. 'gov') to avoid false positives
            max_dist = 1 if len(legit) == 4 else 2
            dist = Levenshtein.distance(domain, legit)
            if 0 < dist <= max_dist:
                flags.append(
                    HeuristicFlag(
                        rule="typosquatting",
                        description=(
                            f"Domain '{registered_domain}' is {dist} edit(s) "
                            f"away from '{brand}' brand domain."
                        ),
                        severity="high",
                        matched_value=registered_domain,
                    )
                )


def _check_suspicious_tld_and_path(
    data: DynamicAnalysisResult,
    flags: list[HeuristicFlag],
    submitted_url: str | None = None,
) -> None:
    """Flag high-abuse TLDs and deceptive domain-like paths (e.g. /co.ill)."""
    target_url = data.final_url or submitted_url
    if not target_url:
        return

    parts = extract_domain_parts(target_url)
    suffix = (parts["suffix"] or "").lower()
    registered_domain = parts["registered_domain"] or (parts["domain"] or "")
    if suffix in _SUSPICIOUS_TLDS:
        flags.append(
            HeuristicFlag(
                rule="suspicious_tld",
                description=f"Domain uses high-abuse TLD '.{suffix}'.",
                severity="low",
                matched_value=registered_domain,
            )
        )

    from urllib.parse import urlparse

    path = urlparse(target_url).path or ""
    m = _DECEPTIVE_PATH_RE.search(path)
    if m:
        flags.append(
            HeuristicFlag(
                rule="deceptive_path",
                description=f"URL path contains deceptive spoofing token '{m.group()}'.",
                severity="medium",
                matched_value=m.group(),
            )
        )


_SCRIPT_STYLE_RE = re.compile(
    r"<(script|style)[^>]*>.*?</\1>|<[^>]+>",
    re.IGNORECASE | re.DOTALL,
)


def _check_suspicious_keywords(
    data: DynamicAnalysisResult,
    flags: list[HeuristicFlag],
    submitted_url: str | None = None,
) -> None:
    """Scan visible page title and stripped HTML text for unique phishing keywords."""
    visible_html = _SCRIPT_STYLE_RE.sub(" ", data.html_snippet or "")
    text_sources = [
        ("page_title", data.page_title or ""),
        ("html_body", visible_html),
    ]
    seen: set[str] = set()
    for source_name, text in text_sources:
        for m in _SUSPICIOUS_KEYWORDS.finditer(text):
            kw = m.group().lower()
            if kw in seen:
                continue
            seen.add(kw)
            flags.append(
                HeuristicFlag(
                    rule="suspicious_keyword",
                    description=f"Keyword '{m.group()}' found in {source_name}.",
                    severity="low",
                    matched_value=m.group(),
                )
            )
            if len(seen) >= 3:
                return


def _check_new_domain(
    data: DynamicAnalysisResult,
    flags: list[HeuristicFlag],
    submitted_url: str | None = None,
) -> None:
    """Flag recently registered domains (< 30 days high, < 90 days medium)."""
    if data.whois and data.whois.domain_age_days is not None:
        age = data.whois.domain_age_days
        if age < 30:
            flags.append(
                HeuristicFlag(
                    rule="new_domain",
                    description=f"Domain registered only {age} day(s) ago.",
                    severity="high",
                    matched_value=str(age),
                )
            )
        elif age < 90:
            flags.append(
                HeuristicFlag(
                    rule="young_domain",
                    description=f"Domain is relatively young ({age} days old).",
                    severity="medium",
                    matched_value=str(age),
                )
            )


def _check_ssl_mismatch(
    data: DynamicAnalysisResult,
    flags: list[HeuristicFlag],
    submitted_url: str | None = None,
) -> None:
    """Flag when SSL cert org doesn't match the page branding."""
    if not data.ssl or not data.ssl.organization:
        return

    cert_org = data.ssl.organization.lower()
    title = (data.page_title or "").lower()

    # If the page title mentions a known brand but the cert org is different
    for brand in _BRAND_DOMAINS:
        if brand in title and brand not in cert_org:
            flags.append(
                HeuristicFlag(
                    rule="ssl_org_mismatch",
                    description=(
                        f"Page references '{brand}' but SSL cert org is '{data.ssl.organization}'."
                    ),
                    severity="critical",
                    matched_value=data.ssl.organization,
                )
            )


def _check_ssl_validity(
    data: DynamicAnalysisResult,
    flags: list[HeuristicFlag],
    submitted_url: str | None = None,
) -> None:
    """Flag invalid or very new SSL certificates."""
    if not data.ssl:
        return

    if data.ssl.is_valid is False:
        flags.append(
            HeuristicFlag(
                rule="ssl_invalid",
                description="SSL certificate is invalid or expired.",
                severity="high",
            )
        )

    domain_age = data.whois.domain_age_days if data.whois else None
    if data.ssl.age_days is not None and data.ssl.age_days < 7 and domain_age is not None and domain_age < 90:
        flags.append(
            HeuristicFlag(
                rule="ssl_too_new",
                description=f"SSL certificate is only {data.ssl.age_days} day(s) old on a new domain.",
                severity="medium",
                matched_value=str(data.ssl.age_days),
            )
        )


def _check_excessive_redirects(
    data: DynamicAnalysisResult,
    flags: list[HeuristicFlag],
    submitted_url: str | None = None,
) -> None:
    """Flag chains of 4+ redirects (URL-shortener abuse)."""
    if len(data.redirect_chain) >= 4:
        flags.append(
            HeuristicFlag(
                rule="excessive_redirects",
                description=f"URL followed {len(data.redirect_chain)} redirects.",
                severity="medium",
                matched_value=" → ".join(data.redirect_chain[:6]),
            )
        )


# ── Registry ──────────────────────────────────────────────────
_ALL_CHECKS = [
    _check_unreachable_page,
    _check_typosquatting,
    _check_suspicious_tld_and_path,
    _check_suspicious_keywords,
    _check_new_domain,
    _check_ssl_mismatch,
    _check_ssl_validity,
    _check_excessive_redirects,
]
