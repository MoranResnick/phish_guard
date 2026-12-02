"""
PhishGuard — Basic tests for the URL validation utility.
"""

import pytest
from app.utils.url_utils import URLValidationError, validate_and_normalise


class TestValidateAndNormalise:
    def test_valid_https_url(self):
        result = validate_and_normalise("https://example.com/path?q=1")
        assert result.startswith("https://")

    def test_valid_http_url(self):
        result = validate_and_normalise("http://example.com")
        assert result.startswith("http://")

    def test_blocked_javascript_scheme(self):
        with pytest.raises(URLValidationError, match="Blocked scheme"):
            validate_and_normalise("javascript:alert(1)")

    def test_blocked_data_scheme(self):
        with pytest.raises(URLValidationError, match="Blocked scheme"):
            validate_and_normalise("data:text/html,<h1>Hi</h1>")

    def test_blocked_file_scheme(self):
        with pytest.raises(URLValidationError, match="Blocked scheme"):
            validate_and_normalise("file:///etc/passwd")

    def test_private_ip_loopback(self):
        with pytest.raises(URLValidationError, match="private"):
            validate_and_normalise("http://127.0.0.1/admin")

    def test_private_ip_10(self):
        with pytest.raises(URLValidationError, match="private"):
            validate_and_normalise("http://10.0.0.1/secret")

    def test_private_ip_192(self):
        with pytest.raises(URLValidationError, match="private"):
            validate_and_normalise("http://192.168.1.1/router")

    def test_embedded_credentials(self):
        with pytest.raises(URLValidationError, match="credentials"):
            validate_and_normalise("http://user:pass@evil.com")

    def test_no_hostname(self):
        with pytest.raises(URLValidationError):
            validate_and_normalise("https://")

    def test_normalises_case(self):
        result = validate_and_normalise("HTTPS://EXAMPLE.COM/Path")
        assert "example.com" in result
