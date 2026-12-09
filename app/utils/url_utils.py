"""
PhishGuard — URL validation & normalisation helpers.

Defence-in-depth: every URL is sanitised before it touches any service.
"""

from __future__ import annotations

import re
from urllib.parse import urlparse

import tldextract

_TLD_EXTRACTOR = tldextract.TLDExtract(cache_dir=None, suffix_list_urls=())


# ── Dangerous schemes that must NEVER be visited ─────────────
_BLOCKED_SCHEMES = frozenset({"javascript", "data", "file", "ftp", "gopher"})

# ── Private / reserved IP ranges (SSRF protection) ───────────
_PRIVATE_IP_RE = re.compile(
    r"^("
    r"127\."                            # loopback
    r"|10\."                            # 10.0.0.0/8
    r"|172\.(1[6-9]|2\d|3[01])\."       # 172.16.0.0/12
    r"|192\.168\."                      # 192.168.0.0/16
    r"|0\.0\.0\.0"                      # unspecified
    r"|169\.254\."                      # link-local
    r"|::1"                             # IPv6 loopback
    r"|fc[0-9a-f]{2}:"                  # IPv6 ULA
    r"|fe80:"                           # IPv6 link-local
    r")"
)


class URLValidationError(Exception):
    """Raised when a URL fails security validation."""


def validate_and_normalise(raw_url: str) -> str:
    """
    Return a normalised URL string, or raise *URLValidationError*.

    Security checks performed:
    1. Scheme must be http or https.
    2. Hostname must not resolve to a private/reserved IP (SSRF guard).
    3. No embedded credentials (user:pass@host).
    """
    raw_url = raw_url.strip()

    parsed = urlparse(raw_url)

    # 1 — Scheme check
    scheme = (parsed.scheme or "").lower()
    if scheme in _BLOCKED_SCHEMES or scheme not in ("http", "https"):
        raise URLValidationError(
            f"Blocked scheme '{scheme}'. Only http/https are allowed."
        )

    # 2 — Hostname presence
    hostname = parsed.hostname
    if not hostname:
        raise URLValidationError("URL has no hostname.")

    # 3 — SSRF: block private IPs (simple regex; a production system
    #     would also resolve DNS and check the resulting IP).
    if _PRIVATE_IP_RE.match(hostname):
        raise URLValidationError(
            f"Hostname '{hostname}' resolves to a private/reserved IP range."
        )

    # 4 — No embedded credentials
    if parsed.username or parsed.password:
        raise URLValidationError("URLs with embedded credentials are not allowed.")

    # Normalise (lowercase scheme + host)
    normalised = parsed._replace(
        scheme=scheme,
        netloc=parsed.netloc.lower(),
    ).geturl()

    return normalised


def extract_domain_parts(url: str) -> dict[str, str | None]:
    """
    Return ``{"subdomain", "domain", "suffix", "registered_domain"}``
    using the Public Suffix List via *tldextract*.
    """
    ext = _TLD_EXTRACTOR(url)
    return {
        "subdomain": ext.subdomain or None,
        "domain": ext.domain,
        "suffix": ext.suffix,
        "registered_domain": ext.registered_domain,
    }
