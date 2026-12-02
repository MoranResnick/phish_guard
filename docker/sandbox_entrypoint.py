#!/usr/bin/env python3
"""
PhishGuard — Sandbox entrypoint (runs INSIDE the ephemeral Docker container).

This script:
1.  Reads TARGET_URL from the environment.
2.  Launches a headless Chromium browser via Playwright.
3.  Navigates to the URL, following redirects.
4.  Extracts: final URL, redirect chain, page title, HTML snippet,
    screenshot, SSL certificate details.
5.  Queries WHOIS for domain registration age.
6.  Prints a single JSON object to stdout (the orchestrator reads this).
7.  Exits — the container is then force-removed by the host.

Security:
-   Runs as non-root user ``sandbox``.
-   The container's root FS is read-only; only /tmp is writable.
-   Network is an isolated Docker bridge (cannot reach the host).
"""

from __future__ import annotations

import base64
import json
import os
import ssl
import socket
import sys
from datetime import datetime, timezone
from typing import Any
from urllib.parse import urlparse

# ── Playwright ────────────────────────────────────────────────
from playwright.sync_api import sync_playwright, Error as PlaywrightError

# ── WHOIS ─────────────────────────────────────────────────────
try:
    import whois as python_whois
except ImportError:
    python_whois = None  # graceful degradation

# ── Crypto (for SSL cert parsing) ─────────────────────────────
try:
    from cryptography import x509
    from cryptography.x509.oid import NameOID
except ImportError:
    x509 = None


def main() -> None:
    target_url = os.environ.get("TARGET_URL")
    if not target_url:
        print(json.dumps({"error": "TARGET_URL not set"}))
        sys.exit(1)

    result: dict[str, Any] = {
        "final_url": None,
        "redirect_chain": [],
        "page_title": None,
        "html_snippet": None,
        "screenshot_path": None,
        "ssl": {},
        "whois": {},
    }

    # ── Browser session ───────────────────────────────────────
    redirect_chain: list[str] = []

    try:
        with sync_playwright() as pw:
            browser = pw.chromium.launch(
                headless=True,
                args=[
                    "--no-sandbox",
                    "--disable-gpu",
                    "--disable-dev-shm-usage",
                    "--disable-extensions",
                    "--disable-background-networking",
                ],
            )
            context = browser.new_context(
                ignore_https_errors=True,
                java_script_enabled=True,
                user_agent=(
                    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) "
                    "AppleWebKit/537.36 (KHTML, like Gecko) "
                    "Chrome/131.0.0.0 Safari/537.36"
                ),
            )
            page = context.new_page()

            # Track only actual navigation redirects (not CSS/JS/images)
            def _on_response(resp: Any) -> None:
                try:
                    if resp.request.is_navigation_request() and 300 <= resp.status < 400:
                        redirect_chain.append(resp.url)
                except Exception:
                    pass

            page.on("response", _on_response)

            try:
                page.goto(target_url, wait_until="domcontentloaded", timeout=20_000)
                # Give client-side redirects / rendering a short window without hanging on analytics
                try:
                    page.wait_for_load_state("load", timeout=8_000)
                except PlaywrightError:
                    pass
                page.wait_for_timeout(1_500)
            except PlaywrightError as exc:
                result["browser_error"] = str(exc)

            # Even if load timed out partway, extract data if navigation reached a real page
            if page.url and page.url != "about:blank":
                result["final_url"] = page.url
                result["redirect_chain"] = redirect_chain
                try:
                    result["page_title"] = page.title()
                except PlaywrightError:
                    pass
                try:
                    result["html_snippet"] = page.content()[:10_000]
                except PlaywrightError:
                    pass
                try:
                    screenshot_path = "/tmp/screenshot.jpg"
                    screenshot_bytes = page.screenshot(
                        path=screenshot_path, type="jpeg", quality=70, full_page=False
                    )
                    result["screenshot_path"] = screenshot_path
                    result["screenshot_base64"] = base64.b64encode(screenshot_bytes).decode("ascii")
                except PlaywrightError:
                    pass

            browser.close()

    except PlaywrightError as exc:
        result["browser_error"] = str(exc)

    # ── SSL certificate extraction ────────────────────────────
    result["ssl"] = _extract_ssl(result.get("final_url") or target_url)

    # ── WHOIS lookup ──────────────────────────────────────────
    result["whois"] = _extract_whois(result.get("final_url") or target_url)

    # ── Output ────────────────────────────────────────────────
    print(json.dumps(result, default=str))


def _extract_ssl(url: str) -> dict[str, Any]:
    """Connect to the host over TLS and extract cert metadata."""
    info: dict[str, Any] = {}
    parsed = urlparse(url)
    hostname = parsed.hostname
    port = parsed.port or 443

    if not hostname or parsed.scheme != "https":
        return info

    try:
        ctx = ssl.create_default_context()
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE  # we want to inspect even invalid certs

        with socket.create_connection((hostname, port), timeout=10) as sock:
            with ctx.wrap_socket(sock, server_hostname=hostname) as tls:
                der_cert = tls.getpeercert(binary_form=True)

        if x509 and der_cert:
            cert = x509.load_der_x509_certificate(der_cert)
            now = datetime.now(timezone.utc)

            issuer_cn = cert.issuer.get_attributes_for_oid(NameOID.COMMON_NAME)
            subject_cn = cert.subject.get_attributes_for_oid(NameOID.COMMON_NAME)
            org_attrs = cert.subject.get_attributes_for_oid(NameOID.ORGANIZATION_NAME)

            info["issuer"] = issuer_cn[0].value if issuer_cn else None
            info["subject"] = subject_cn[0].value if subject_cn else None
            info["organization"] = org_attrs[0].value if org_attrs else None
            info["valid_from"] = cert.not_valid_before_utc.isoformat()
            info["valid_to"] = cert.not_valid_after_utc.isoformat()
            info["is_valid"] = (
                cert.not_valid_before_utc <= now <= cert.not_valid_after_utc
            )
            info["age_days"] = (now - cert.not_valid_before_utc).days

    except Exception as exc:
        info["error"] = str(exc)

    return info


def _extract_whois(url: str) -> dict[str, Any]:
    """Query WHOIS for the domain and return registration metadata."""
    info: dict[str, Any] = {}

    if python_whois is None:
        info["error"] = "python-whois not installed in sandbox"
        return info

    parsed = urlparse(url)
    domain = parsed.hostname
    if not domain:
        return info

    try:
        w = python_whois.whois(domain)
        creation = w.creation_date
        if isinstance(creation, list):
            creation = creation[0]

        info["registrar"] = w.registrar
        info["creation_date"] = creation.isoformat() if creation else None
        info["registrant_country"] = w.country

        if creation:
            info["domain_age_days"] = (
                datetime.now(timezone.utc) - creation.replace(tzinfo=timezone.utc)
            ).days

        expiry = w.expiration_date
        if isinstance(expiry, list):
            expiry = expiry[0]
        info["expiration_date"] = expiry.isoformat() if expiry else None

    except Exception as exc:
        info["error"] = str(exc)

    return info


if __name__ == "__main__":
    main()
