"""
PhishGuard — Unit tests for the Phase 3 heuristic decision engine.
"""

from app.models.schemas import DynamicAnalysisResult, SSLInfo, WHOISInfo, Verdict
from app.services.decision_engine.heuristics import evaluate


class TestHeuristics:
    def test_legitimate_site_is_safe(self):
        data = DynamicAnalysisResult(
            sandbox_executed=True,
            final_url="https://israelpost.co.il/",
            redirect_chain=[],
            page_title="דואר ישראל",
            html_snippet="<html><script>var session='expired';</script><body>ברוכים הבאים</body></html>",
            ssl=SSLInfo(issuer="WE1", is_valid=True, age_days=12),
            whois=WHOISInfo(domain_age_days=None),
        )
        verdict, confidence, flags = evaluate(data, submitted_url="https://israelpost.co.il")
        assert verdict == Verdict.SAFE
        assert confidence >= 0.9
        assert flags == []

    def test_short_domain_not_flagged_by_3_letter_brand(self):
        data = DynamicAnalysisResult(
            sandbox_executed=True,
            final_url="https://box.com/",
            page_title="Box",
            html_snippet="<html><body>Cloud storage</body></html>",
            ssl=SSLInfo(is_valid=True, age_days=30),
            whois=WHOISInfo(domain_age_days=5000),
        )
        verdict, _, flags = evaluate(data, submitted_url="https://box.com")
        assert verdict == Verdict.SAFE
        assert all(f.rule != "typosquatting" for f in flags)

    def test_unreachable_suspicious_domain_fails_closed(self):
        data = DynamicAnalysisResult(
            sandbox_executed=True,
            final_url=None,
            whois=WHOISInfo(domain_age_days=83),
        )
        verdict, _, flags = evaluate(data, submitted_url="https://govvo.cc/co.ill")
        assert verdict == Verdict.PHISHING
        rules = {f.rule for f in flags}
        assert "page_unreachable" in rules
        assert "deceptive_path" in rules
        assert "young_domain" in rules

    def test_new_ssl_on_unknown_age_co_il_domain_does_not_false_positive(self):
        data = DynamicAnalysisResult(
            sandbox_executed=True,
            final_url="https://israelpost.co.il/",
            page_title="דואר ישראל",
            html_snippet="<html><body>מעקב משלוחים</body></html>",
            ssl=SSLInfo(is_valid=True, age_days=2),
            whois=WHOISInfo(domain_age_days=None),
        )
        verdict, _, flags = evaluate(data, submitted_url="https://israelpost.co.il")
        assert verdict == Verdict.SAFE
        assert flags == []
