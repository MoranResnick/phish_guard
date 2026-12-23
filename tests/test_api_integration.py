"""
PhishGuard — Integration tests for the FastAPI endpoint and orchestrator.

All external Threat Intelligence APIs and the Docker sandbox are mocked so
these tests run fast, offline, and without consuming API quotas.
"""

from __future__ import annotations

from types import SimpleNamespace
from unittest.mock import AsyncMock, patch

import pytest
from fastapi.testclient import TestClient

from app.api import routes
from app.main import app
from app.models.schemas import (
    AnalysisPhase,
    DynamicAnalysisResult,
    SSLInfo,
    ThreatIntelResult,
    Verdict,
    WHOISInfo,
)

_TEST_API_KEY = "test-secret-key"
_AUTH_HEADERS = {"X-API-Key": _TEST_API_KEY}


@pytest.fixture(autouse=True)
def _reset_rate_limit_and_settings(monkeypatch):
    """Isolate rate-limit buckets and API security settings per test."""
    routes._REQUEST_LOG.clear()
    fake_settings = SimpleNamespace(
        api_access_key=_TEST_API_KEY,
        rate_limit_per_minute=3,
    )
    monkeypatch.setattr(routes, "get_settings", lambda: fake_settings)
    yield
    routes._REQUEST_LOG.clear()


@pytest.fixture
def client() -> TestClient:
    return TestClient(app)


def _ti(provider: str, malicious: bool | None, score: float | None = 0.0) -> ThreatIntelResult:
    return ThreatIntelResult(provider=provider, malicious=malicious, score=score)


class TestAPISecurity:
    def test_health_check_does_not_require_api_key(self, client: TestClient):
        resp = client.get("/api/v1/health")
        assert resp.status_code == 200
        assert resp.json() == {"status": "ok", "service": "phishguard"}

    def test_analyze_url_rejects_missing_api_key(self, client: TestClient):
        resp = client.post("/api/v1/analyze-url", json={"url": "https://example.com"})
        assert resp.status_code == 401

    def test_analyze_url_rejects_invalid_api_key(self, client: TestClient):
        resp = client.post(
            "/api/v1/analyze-url",
            json={"url": "https://example.com"},
            headers={"X-API-Key": "wrong-key"},
        )
        assert resp.status_code == 401

    def test_analyze_url_blocks_private_ip_ssrf(self, client: TestClient):
        with patch("app.api.routes.analyse_url", new_callable=AsyncMock) as mock_analyse:
            resp = client.post(
                "/api/v1/analyze-url",
                json={"url": "http://127.0.0.1/admin"},
                headers=_AUTH_HEADERS,
            )
        assert resp.status_code == 422
        mock_analyse.assert_not_called()

    def test_rate_limit_returns_429(self, client: TestClient):
        mock_clean = AsyncMock(return_value=_ti("virustotal", False, 0.0))
        mock_clean_us = AsyncMock(return_value=_ti("urlscan", False, 0.0))
        mock_none = AsyncMock(return_value=_ti("google_safe_browsing", None, None))
        mock_pt = AsyncMock(return_value=_ti("phishtank", None, None))

        with (
            patch("app.services.orchestrator.virustotal.check_url", mock_clean),
            patch("app.services.orchestrator.urlscan.check_url", mock_clean_us),
            patch("app.services.orchestrator.google_safebrowsing.check_url", mock_none),
            patch("app.services.orchestrator.phishtank.check_url", mock_pt),
        ):
            statuses = [
                client.post(
                    "/api/v1/analyze-url",
                    json={"url": "https://example.com"},
                    headers=_AUTH_HEADERS,
                ).status_code
                for _ in range(4)
            ]

        assert statuses == [200, 200, 200, 429]


class TestOrchestratorFlow:
    def test_phase1_fast_path_returns_phishing_and_skips_sandbox(self, client: TestClient):
        with (
            patch(
                "app.services.orchestrator.virustotal.check_url",
                new=AsyncMock(return_value=_ti("virustotal", True, 0.85)),
            ),
            patch(
                "app.services.orchestrator.urlscan.check_url",
                new=AsyncMock(return_value=_ti("urlscan", None, None)),
            ),
            patch(
                "app.services.orchestrator.google_safebrowsing.check_url",
                new=AsyncMock(return_value=_ti("google_safe_browsing", None, None)),
            ),
            patch(
                "app.services.orchestrator.phishtank.check_url",
                new=AsyncMock(return_value=_ti("phishtank", None, None)),
            ),
            patch(
                "app.services.orchestrator.run_sandbox_analysis",
                new_callable=AsyncMock,
            ) as mock_sandbox,
        ):
            resp = client.post(
                "/api/v1/analyze-url",
                json={"url": "https://evil-phish.example/login"},
                headers=_AUTH_HEADERS,
            )

        assert resp.status_code == 200
        body = resp.json()
        assert body["verdict"] == Verdict.PHISHING.value
        assert body["decided_in_phase"] == AnalysisPhase.STATIC.value
        mock_sandbox.assert_not_called()

    def test_phase1_all_clean_returns_safe_and_skips_sandbox(self, client: TestClient):
        with (
            patch(
                "app.services.orchestrator.virustotal.check_url",
                new=AsyncMock(return_value=_ti("virustotal", False, 0.0)),
            ),
            patch(
                "app.services.orchestrator.urlscan.check_url",
                new=AsyncMock(return_value=_ti("urlscan", False, 0.0)),
            ),
            patch(
                "app.services.orchestrator.google_safebrowsing.check_url",
                new=AsyncMock(return_value=_ti("google_safe_browsing", None, None)),
            ),
            patch(
                "app.services.orchestrator.phishtank.check_url",
                new=AsyncMock(return_value=_ti("phishtank", None, None)),
            ),
            patch(
                "app.services.orchestrator.run_sandbox_analysis",
                new_callable=AsyncMock,
            ) as mock_sandbox,
        ):
            resp = client.post(
                "/api/v1/analyze-url",
                json={"url": "https://google.com"},
                headers=_AUTH_HEADERS,
            )

        assert resp.status_code == 200
        body = resp.json()
        assert body["verdict"] == Verdict.SAFE.value
        assert body["decided_in_phase"] == AnalysisPhase.STATIC.value
        mock_sandbox.assert_not_called()

    def test_sandbox_failure_fails_closed_as_suspicious(self, client: TestClient):
        with (
            patch(
                "app.services.orchestrator.virustotal.check_url",
                new=AsyncMock(return_value=_ti("virustotal", None, None)),
            ),
            patch(
                "app.services.orchestrator.urlscan.check_url",
                new=AsyncMock(return_value=_ti("urlscan", None, None)),
            ),
            patch(
                "app.services.orchestrator.google_safebrowsing.check_url",
                new=AsyncMock(return_value=_ti("google_safe_browsing", None, None)),
            ),
            patch(
                "app.services.orchestrator.phishtank.check_url",
                new=AsyncMock(return_value=_ti("phishtank", None, None)),
            ),
            patch(
                "app.services.orchestrator.run_sandbox_analysis",
                new=AsyncMock(
                    return_value=DynamicAnalysisResult(
                        sandbox_executed=False,
                        error="Docker daemon unavailable",
                    )
                ),
            ),
        ):
            resp = client.post(
                "/api/v1/analyze-url",
                json={"url": "https://unknown-site.example"},
                headers=_AUTH_HEADERS,
            )

        assert resp.status_code == 200
        body = resp.json()
        assert body["verdict"] == Verdict.SUSPICIOUS.value
        assert body["decided_in_phase"] == AnalysisPhase.DYNAMIC.value
        assert any(f["rule"] == "sandbox_unavailable" for f in body["heuristic_flags"])

    def test_phase2_and_phase3_clean_site_returns_safe(self, client: TestClient):
        with (
            patch(
                "app.services.orchestrator.virustotal.check_url",
                new=AsyncMock(return_value=_ti("virustotal", None, None)),
            ),
            patch(
                "app.services.orchestrator.urlscan.check_url",
                new=AsyncMock(return_value=_ti("urlscan", None, None)),
            ),
            patch(
                "app.services.orchestrator.google_safebrowsing.check_url",
                new=AsyncMock(return_value=_ti("google_safe_browsing", None, None)),
            ),
            patch(
                "app.services.orchestrator.phishtank.check_url",
                new=AsyncMock(return_value=_ti("phishtank", None, None)),
            ),
            patch(
                "app.services.orchestrator.run_sandbox_analysis",
                new=AsyncMock(
                    return_value=DynamicAnalysisResult(
                        sandbox_executed=True,
                        final_url="https://example.com/",
                        redirect_chain=[],
                        page_title="Example Domain",
                        html_snippet="<html><body>Hello</body></html>",
                        ssl=SSLInfo(is_valid=True, age_days=30),
                        whois=WHOISInfo(domain_age_days=5000),
                    )
                ),
            ),
        ):
            resp = client.post(
                "/api/v1/analyze-url",
                json={"url": "https://example.com"},
                headers=_AUTH_HEADERS,
            )

        assert resp.status_code == 200
        body = resp.json()
        assert body["verdict"] == Verdict.SAFE.value
        assert body["decided_in_phase"] == AnalysisPhase.HEURISTIC.value
        assert body["heuristic_flags"] == []
