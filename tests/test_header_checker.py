"""
WebGuard Scanner - Header Checker Test Suite
=============================================
Unit tests for :mod:`core.header_checker` using :mod:`pytest` and
:mod:`unittest.mock`. No real HTTP requests are made.

Test Groups:
    TestHeaderFinding       - Dataclass construction & field defaults
    TestValidateHsts        - HSTS value validator edge cases
    TestValidateCsp         - CSP value validator edge cases
    TestValidateXFrameOpts  - X-Frame-Options validator
    TestValidateReferrer    - Referrer-Policy validator
    TestEvaluatePolicy      - _evaluate_policy() logic (present/missing/weak)
    TestFetchHeaders        - _fetch_headers() HTTP, timeout, conn-error paths
    TestCheckHeaders        - Full check_headers() integration (mocked session)

Run::

    pytest tests/test_header_checker.py -v
    pytest tests/test_header_checker.py -v --cov=core.header_checker --cov-report=term-missing
"""

from __future__ import annotations

from typing import Dict
from unittest.mock import MagicMock, patch, call

import pytest
import requests

from core.header_checker import (
    HeaderFinding,
    Severity,
    _HEADER_POLICIES,
    _evaluate_policy,
    _fetch_headers,
    _validate_csp,
    _validate_hsts,
    _validate_referrer_policy,
    _validate_x_frame_options,
    check_headers,
)


# ══════════════════════════════════════════════════════════════════════════════
# Helpers
# ══════════════════════════════════════════════════════════════════════════════

TARGET_URL = "https://example.com"


def _mock_response(
    status_code: int = 200,
    headers: Dict[str, str] | None = None,
) -> MagicMock:
    """Build a minimal mock :class:`requests.Response`."""
    resp = MagicMock()
    resp.status_code = status_code
    resp.headers = headers or {}
    return resp


def _all_secure_headers() -> Dict[str, str]:
    """Return a response headers dict that satisfies every policy."""
    return {
        "Content-Security-Policy": "default-src 'self'; object-src 'none';",
        "Strict-Transport-Security": "max-age=31536000; includeSubDomains; preload",
        "X-Frame-Options": "DENY",
        "X-Content-Type-Options": "nosniff",
        "Referrer-Policy": "strict-origin-when-cross-origin",
        "Permissions-Policy": "camera=(), microphone=(), geolocation=()",
    }


# ══════════════════════════════════════════════════════════════════════════════
# 1. HeaderFinding dataclass
# ══════════════════════════════════════════════════════════════════════════════


class TestHeaderFinding:
    """Tests for :class:`HeaderFinding` construction."""

    def test_required_fields_present(self):
        f = HeaderFinding(
            header_name="X-Frame-Options",
            exists=True,
            severity=Severity.MEDIUM,
            recommendation="Use DENY.",
        )
        assert f.header_name == "X-Frame-Options"
        assert f.exists is True
        assert f.severity == "medium"

    def test_default_current_value_is_none(self):
        f = HeaderFinding(
            header_name="CSP",
            exists=False,
            severity=Severity.HIGH,
            recommendation="Add CSP.",
        )
        assert f.current_value is None

    def test_default_status_is_missing(self):
        f = HeaderFinding(
            header_name="CSP",
            exists=False,
            severity=Severity.HIGH,
            recommendation="Add CSP.",
        )
        assert f.status == "missing"

    def test_explicit_status_and_value(self):
        f = HeaderFinding(
            header_name="CSP",
            exists=True,
            severity=Severity.INFO,
            recommendation="OK",
            current_value="default-src 'self'",
            status="present",
        )
        assert f.current_value == "default-src 'self'"
        assert f.status == "present"


# ══════════════════════════════════════════════════════════════════════════════
# 2. _validate_hsts
# ══════════════════════════════════════════════════════════════════════════════


class TestValidateHsts:
    """Tests for the HSTS value validator."""

    def test_valid_hsts_returns_none(self):
        assert _validate_hsts("max-age=31536000; includeSubDomains") is None

    def test_missing_max_age_returns_weakness(self):
        result = _validate_hsts("includeSubDomains; preload")
        assert result is not None
        assert "max-age" in result.lower()

    def test_max_age_below_one_year_returns_weakness(self):
        result = _validate_hsts("max-age=3600")
        assert result is not None
        assert "below" in result.lower()

    def test_max_age_exactly_one_year_is_valid(self):
        assert _validate_hsts("max-age=31536000") is None

    def test_invalid_max_age_integer_returns_weakness(self):
        result = _validate_hsts("max-age=abc")
        assert result is not None
        assert "not a valid integer" in result.lower()

    def test_preload_included_is_valid(self):
        assert _validate_hsts("max-age=63072000; includeSubDomains; preload") is None


# ══════════════════════════════════════════════════════════════════════════════
# 3. _validate_csp
# ══════════════════════════════════════════════════════════════════════════════


class TestValidateCsp:
    """Tests for the CSP value validator."""

    def test_valid_csp_returns_none(self):
        assert _validate_csp("default-src 'self'; object-src 'none';") is None

    def test_unsafe_inline_returns_weakness(self):
        result = _validate_csp("default-src 'self'; script-src 'unsafe-inline'")
        assert result is not None
        assert "unsafe-inline" in result

    def test_unsafe_eval_returns_weakness(self):
        result = _validate_csp("default-src 'self'; script-src 'unsafe-eval'")
        assert result is not None
        assert "unsafe-eval" in result

    def test_empty_csp_returns_weakness(self):
        result = _validate_csp("   ")
        assert result is not None

    def test_case_insensitive_detection(self):
        result = _validate_csp("default-src 'self'; script-src 'UNSAFE-INLINE'")
        assert result is not None


# ══════════════════════════════════════════════════════════════════════════════
# 4. _validate_x_frame_options
# ══════════════════════════════════════════════════════════════════════════════


class TestValidateXFrameOptions:
    """Tests for the X-Frame-Options validator."""

    def test_deny_is_valid(self):
        assert _validate_x_frame_options("DENY") is None

    def test_sameorigin_is_valid(self):
        assert _validate_x_frame_options("SAMEORIGIN") is None

    def test_lowercase_deny_is_valid(self):
        assert _validate_x_frame_options("deny") is None

    def test_allow_from_returns_weakness(self):
        result = _validate_x_frame_options("ALLOW-FROM https://trusted.com")
        assert result is not None
        assert "recognised" in result.lower()

    def test_arbitrary_value_returns_weakness(self):
        result = _validate_x_frame_options("INVALID")
        assert result is not None


# ══════════════════════════════════════════════════════════════════════════════
# 5. _validate_referrer_policy
# ══════════════════════════════════════════════════════════════════════════════


class TestValidateReferrerPolicy:
    """Tests for the Referrer-Policy validator."""

    def test_strict_origin_is_valid(self):
        assert _validate_referrer_policy("strict-origin-when-cross-origin") is None

    def test_no_referrer_is_valid(self):
        assert _validate_referrer_policy("no-referrer") is None

    def test_unsafe_url_returns_weakness(self):
        result = _validate_referrer_policy("unsafe-url")
        assert result is not None
        assert "leaks" in result.lower()

    def test_no_referrer_when_downgrade_returns_weakness(self):
        result = _validate_referrer_policy("no-referrer-when-downgrade")
        assert result is not None

    def test_origin_only_is_valid(self):
        assert _validate_referrer_policy("origin") is None


# ══════════════════════════════════════════════════════════════════════════════
# 6. _evaluate_policy
# ══════════════════════════════════════════════════════════════════════════════


class TestEvaluatePolicy:
    """Tests for _evaluate_policy() logic."""

    def _policy(self, name: str) -> object:
        """Find policy by name from the registry."""
        for p in _HEADER_POLICIES:
            if p.name == name:
                return p
        raise KeyError(name)

    def test_missing_header_sets_exists_false(self):
        policy = self._policy("X-Frame-Options")
        finding = _evaluate_policy(policy, {})
        assert finding.exists is False
        assert finding.status == "missing"
        assert finding.current_value is None

    def test_missing_header_uses_policy_severity(self):
        policy = self._policy("Content-Security-Policy")
        finding = _evaluate_policy(policy, {})
        assert finding.severity == Severity.HIGH

    def test_present_valid_header_sets_status_present(self):
        policy = self._policy("X-Frame-Options")
        finding = _evaluate_policy(policy, {"x-frame-options": "DENY"})
        assert finding.exists is True
        assert finding.status == "present"
        assert finding.severity == Severity.INFO
        assert finding.current_value == "DENY"

    def test_present_weak_hsts_sets_status_weak(self):
        policy = self._policy("Strict-Transport-Security")
        finding = _evaluate_policy(
            policy, {"strict-transport-security": "max-age=60"}
        )
        assert finding.exists is True
        assert finding.status == "weak"
        assert finding.severity == Severity.HIGH

    def test_present_weak_csp_includes_weakness_in_recommendation(self):
        policy = self._policy("Content-Security-Policy")
        finding = _evaluate_policy(
            policy, {"content-security-policy": "default-src 'unsafe-inline'"}
        )
        assert finding.status == "weak"
        assert "unsafe-inline" in finding.recommendation

    def test_header_without_validator_always_present_if_exists(self):
        """X-Content-Type-Options and Permissions-Policy have no validator."""
        policy = self._policy("X-Content-Type-Options")
        finding = _evaluate_policy(
            policy, {"x-content-type-options": "nosniff"}
        )
        assert finding.status == "present"
        assert finding.exists is True

    def test_header_lookup_is_case_insensitive(self):
        """normalised_headers must use lowercase keys."""
        policy = self._policy("X-Frame-Options")
        finding = _evaluate_policy(policy, {"x-frame-options": "SAMEORIGIN"})
        assert finding.exists is True


# ══════════════════════════════════════════════════════════════════════════════
# 7. _fetch_headers
# ══════════════════════════════════════════════════════════════════════════════


class TestFetchHeaders:
    """Tests for _fetch_headers() HTTP layer."""

    @patch("core.header_checker.requests.Session")
    def test_returns_headers_on_200(self, MockSession):
        session = MagicMock()
        MockSession.return_value = session
        session.request.return_value = _mock_response(
            200, {"X-Frame-Options": "DENY"}
        )
        result = _fetch_headers(TARGET_URL, timeout=5)
        assert result == {"X-Frame-Options": "DENY"}

    @patch("core.header_checker.requests.Session")
    def test_head_200_does_not_retry_with_get(self, MockSession):
        session = MagicMock()
        MockSession.return_value = session
        session.request.return_value = _mock_response(200, {"X-Frame-Options": "DENY"})
        _fetch_headers(TARGET_URL, timeout=5)
        # Should only call once (HEAD is sufficient)
        assert session.request.call_count == 1

    @patch("core.header_checker.requests.Session")
    def test_head_405_retries_with_get(self, MockSession):
        session = MagicMock()
        MockSession.return_value = session
        head_resp = _mock_response(405, {})
        get_resp = _mock_response(200, {"CSP": "default-src 'self'"})
        session.request.side_effect = [head_resp, get_resp]

        result = _fetch_headers(TARGET_URL, timeout=5)

        assert result is not None
        assert session.request.call_count == 2

    @patch("core.header_checker.requests.Session")
    def test_returns_none_on_timeout(self, MockSession):
        session = MagicMock()
        MockSession.return_value = session
        session.request.side_effect = requests.Timeout()
        result = _fetch_headers(TARGET_URL, timeout=5)
        assert result is None

    @patch("core.header_checker.requests.Session")
    def test_returns_none_on_connection_error(self, MockSession):
        session = MagicMock()
        MockSession.return_value = session
        session.request.side_effect = requests.ConnectionError("refused")
        result = _fetch_headers(TARGET_URL, timeout=5)
        assert result is None

    @patch("core.header_checker.requests.Session")
    def test_returns_none_on_5xx(self, MockSession):
        session = MagicMock()
        MockSession.return_value = session
        session.request.return_value = _mock_response(500, {})
        result = _fetch_headers(TARGET_URL, timeout=5)
        assert result is None

    @patch("core.header_checker.requests.Session")
    def test_returns_none_on_get_4xx_after_head_4xx(self, MockSession):
        session = MagicMock()
        MockSession.return_value = session
        session.request.side_effect = [
            _mock_response(403, {}),
            _mock_response(403, {}),
        ]
        result = _fetch_headers(TARGET_URL, timeout=5)
        assert result is None


# ══════════════════════════════════════════════════════════════════════════════
# 8. check_headers() integration
# ══════════════════════════════════════════════════════════════════════════════


class TestCheckHeaders:
    """Integration tests for the public check_headers() function."""

    @patch("core.header_checker._fetch_headers")
    def test_returns_empty_list_when_fetch_fails(self, mock_fetch):
        mock_fetch.return_value = None
        result = check_headers(TARGET_URL)
        assert result == []

    @patch("core.header_checker._fetch_headers")
    def test_returns_one_finding_per_policy(self, mock_fetch):
        mock_fetch.return_value = {}  # all headers missing
        result = check_headers(TARGET_URL)
        assert len(result) == len(_HEADER_POLICIES)

    @patch("core.header_checker._fetch_headers")
    def test_all_headers_missing_severity_assigned(self, mock_fetch):
        mock_fetch.return_value = {}
        result = check_headers(TARGET_URL)
        missing = [f for f in result if f.status == "missing"]
        assert len(missing) == len(_HEADER_POLICIES)
        # Verify specific severities for key headers
        by_name = {f.header_name: f for f in result}
        assert by_name["Content-Security-Policy"].severity == Severity.HIGH
        assert by_name["Strict-Transport-Security"].severity == Severity.HIGH
        assert by_name["X-Frame-Options"].severity == Severity.MEDIUM
        assert by_name["X-Content-Type-Options"].severity == Severity.MEDIUM
        assert by_name["Referrer-Policy"].severity == Severity.LOW
        assert by_name["Permissions-Policy"].severity == Severity.LOW

    @patch("core.header_checker._fetch_headers")
    def test_all_secure_headers_status_present(self, mock_fetch):
        mock_fetch.return_value = {
            k.lower(): v for k, v in _all_secure_headers().items()
        }
        result = check_headers(TARGET_URL)
        for finding in result:
            assert finding.status == "present", (
                f"{finding.header_name} expected 'present', got '{finding.status}'"
            )

    @patch("core.header_checker._fetch_headers")
    def test_weak_hsts_flagged(self, mock_fetch):
        mock_fetch.return_value = {
            "strict-transport-security": "max-age=300",
        }
        result = check_headers(TARGET_URL)
        by_name = {f.header_name: f for f in result}
        hsts = by_name["Strict-Transport-Security"]
        assert hsts.exists is True
        assert hsts.status == "weak"

    @patch("core.header_checker._fetch_headers")
    def test_weak_csp_unsafe_inline_flagged(self, mock_fetch):
        mock_fetch.return_value = {
            "content-security-policy": "default-src 'self' 'unsafe-inline'",
        }
        result = check_headers(TARGET_URL)
        by_name = {f.header_name: f for f in result}
        csp = by_name["Content-Security-Policy"]
        assert csp.status == "weak"
        assert "unsafe-inline" in csp.recommendation

    @patch("core.header_checker._fetch_headers")
    def test_x_content_type_options_nosniff_is_present(self, mock_fetch):
        mock_fetch.return_value = {"x-content-type-options": "nosniff"}
        result = check_headers(TARGET_URL)
        by_name = {f.header_name: f for f in result}
        assert by_name["X-Content-Type-Options"].status == "present"

    @patch("core.header_checker._fetch_headers")
    def test_existing_headers_carry_current_value(self, mock_fetch):
        mock_fetch.return_value = {"x-frame-options": "DENY"}
        result = check_headers(TARGET_URL)
        by_name = {f.header_name: f for f in result}
        assert by_name["X-Frame-Options"].current_value == "DENY"

    @patch("core.header_checker._fetch_headers")
    def test_missing_headers_have_no_current_value(self, mock_fetch):
        mock_fetch.return_value = {}
        result = check_headers(TARGET_URL)
        by_name = {f.header_name: f for f in result}
        assert by_name["Content-Security-Policy"].current_value is None

    @patch("core.header_checker._fetch_headers")
    def test_header_names_match_policy_registry(self, mock_fetch):
        """Ensures output order and names align with the policy registry."""
        mock_fetch.return_value = {}
        result = check_headers(TARGET_URL)
        expected_names = [p.name for p in _HEADER_POLICIES]
        actual_names = [f.header_name for f in result]
        assert actual_names == expected_names

    @patch("core.header_checker._fetch_headers")
    def test_mixed_present_and_missing(self, mock_fetch):
        mock_fetch.return_value = {
            "x-frame-options": "DENY",
            "x-content-type-options": "nosniff",
        }
        result = check_headers(TARGET_URL)
        by_name = {f.header_name: f for f in result}

        assert by_name["X-Frame-Options"].status == "present"
        assert by_name["X-Content-Type-Options"].status == "present"
        assert by_name["Content-Security-Policy"].status == "missing"
        assert by_name["Strict-Transport-Security"].status == "missing"
        assert by_name["Referrer-Policy"].status == "missing"
        assert by_name["Permissions-Policy"].status == "missing"

    @patch("core.header_checker._fetch_headers")
    def test_header_matching_is_case_insensitive(self, mock_fetch):
        """Server headers with mixed case must still be detected."""
        mock_fetch.return_value = {
            "CONTENT-SECURITY-POLICY".lower(): "default-src 'self'",
        }
        result = check_headers(TARGET_URL)
        by_name = {f.header_name: f for f in result}
        assert by_name["Content-Security-Policy"].exists is True

    @patch("core.header_checker._fetch_headers")
    def test_unsafe_referrer_policy_is_weak(self, mock_fetch):
        mock_fetch.return_value = {"referrer-policy": "unsafe-url"}
        result = check_headers(TARGET_URL)
        by_name = {f.header_name: f for f in result}
        rp = by_name["Referrer-Policy"]
        assert rp.status == "weak"
        assert "leaks" in rp.recommendation.lower()
