"""
WebGuard Scanner - XSS Scanner Test Suite
==========================================
Unit tests for :mod:`core.xss_scanner` using :mod:`pytest` and
:mod:`unittest.mock`. No real HTTP traffic is generated.

Test Groups:
    TestXSSFinding          – Dataclass construction and field defaults
    TestSeverityRank        – Internal verdict ranking helper
    TestGetInjectableInputs – Filtering injectable vs non-injectable fields
    TestBuildFormData       – Correct payload placement in form data dict
    TestAnalyseResponse     – Core reflection detection for all three verdicts
    TestSubmitForm          – HTTP submission: GET/POST, errors, timeout
    TestTestField           – Per-field testing: fail-fast, best-of-payloads
    TestScanXss             – Full public API integration tests

Run::

    pytest tests/test_xss_scanner.py -v
    pytest tests/test_xss_scanner.py -v --cov=core.xss_scanner --cov-report=term-missing
"""

from __future__ import annotations

from typing import List
from unittest.mock import MagicMock, patch

import pytest
import requests

from core.crawler import FormInfo, FormInput
from core.xss_scanner import (
    VERDICT_POSSIBLY,
    VERDICT_SAFE,
    VERDICT_VULNERABLE,
    XSSFinding,
    _PAYLOADS,
    _analyse_response,
    _build_form_data,
    _get_injectable_inputs,
    _severity_rank,
    _submit_form,
    _test_field,
    scan_xss,
)


# ══════════════════════════════════════════════════════════════════════════════
# Fixtures & helpers
# ══════════════════════════════════════════════════════════════════════════════

BASE_URL    = "https://example.com"
ACTION_URL  = "https://example.com/search"


def _input(name: str, type_: str = "text", value: str | None = None) -> FormInput:
    """Shortcut to build a :class:`FormInput`."""
    return FormInput(name=name, input_type=type_, value=value)


def _form(
    inputs: List[FormInput],
    action: str = ACTION_URL,
    method: str = "get",
) -> FormInfo:
    """Shortcut to build a :class:`FormInfo`."""
    return FormInfo(
        page_url=BASE_URL,
        action=action,
        method=method,
        inputs=inputs,
    )


def _mock_session(response_html: str = "", status_code: int = 200) -> MagicMock:
    """Build a mock session whose request() returns a preset response."""
    resp = MagicMock()
    resp.status_code = status_code
    resp.text = response_html
    session = MagicMock()
    session.get.return_value = resp
    session.post.return_value = resp
    return session


# Representative payloads for analysis tests
_FIRST_PAYLOAD, _FIRST_MARKER = _PAYLOADS[0]   # '<script>/*WGXSS1*/alert(1)</script>'  / 'WGXSS1'
_SECOND_PAYLOAD, _SECOND_MARKER = _PAYLOADS[1]  # '<img ...WGXSS2...>'                   / 'WGXSS2'


# ══════════════════════════════════════════════════════════════════════════════
# 1. XSSFinding dataclass
# ══════════════════════════════════════════════════════════════════════════════


class TestXSSFinding:
    """Tests for :class:`XSSFinding` construction."""

    def test_required_fields_set(self):
        f = XSSFinding(
            field_name="q",
            payload_used="<script>alert(1)</script>",
            verdict=VERDICT_VULNERABLE,
            severity="high",
            evidence="payload reflected verbatim",
        )
        assert f.field_name == "q"
        assert f.verdict == VERDICT_VULNERABLE
        assert f.severity == "high"

    def test_defaults_for_optional_fields(self):
        f = XSSFinding(
            field_name="q",
            payload_used="test",
            verdict=VERDICT_SAFE,
            severity="info",
            evidence="nothing found",
        )
        assert f.form_action == ""
        assert f.form_method == "get"

    def test_explicit_form_action_and_method(self):
        f = XSSFinding(
            field_name="msg",
            payload_used="<svg>",
            verdict=VERDICT_POSSIBLY,
            severity="medium",
            evidence="marker found encoded",
            form_action="https://example.com/comment",
            form_method="post",
        )
        assert f.form_action == "https://example.com/comment"
        assert f.form_method == "post"


# ══════════════════════════════════════════════════════════════════════════════
# 2. _severity_rank
# ══════════════════════════════════════════════════════════════════════════════


class TestSeverityRank:
    """Tests for the internal verdict ranking helper."""

    def test_vulnerable_is_highest(self):
        assert _severity_rank(VERDICT_VULNERABLE) == 2

    def test_possibly_is_middle(self):
        assert _severity_rank(VERDICT_POSSIBLY) == 1

    def test_safe_is_lowest(self):
        assert _severity_rank(VERDICT_SAFE) == 0

    def test_unknown_verdict_returns_zero(self):
        assert _severity_rank("Unknown") == 0

    def test_vulnerable_beats_possibly(self):
        assert _severity_rank(VERDICT_VULNERABLE) > _severity_rank(VERDICT_POSSIBLY)


# ══════════════════════════════════════════════════════════════════════════════
# 3. _get_injectable_inputs
# ══════════════════════════════════════════════════════════════════════════════


class TestGetInjectableInputs:
    """Tests for injectable field filtering."""

    def test_text_input_is_injectable(self):
        form = _form([_input("q", "text")])
        result = _get_injectable_inputs(form)
        assert len(result) == 1
        assert result[0].name == "q"

    def test_textarea_is_injectable(self):
        form = _form([_input("body", "textarea")])
        result = _get_injectable_inputs(form)
        assert len(result) == 1

    def test_hidden_input_is_injectable(self):
        form = _form([_input("token", "hidden")])
        assert len(_get_injectable_inputs(form)) == 1

    def test_password_is_injectable(self):
        form = _form([_input("pwd", "password")])
        assert len(_get_injectable_inputs(form)) == 1

    def test_submit_button_is_not_injectable(self):
        form = _form([_input("submit_btn", "submit")])
        assert _get_injectable_inputs(form) == []

    def test_checkbox_is_not_injectable(self):
        form = _form([_input("agree", "checkbox")])
        assert _get_injectable_inputs(form) == []

    def test_select_is_not_injectable(self):
        form = _form([_input("role", "select")])
        assert _get_injectable_inputs(form) == []

    def test_input_without_name_is_excluded(self):
        inp = FormInput(name=None, input_type="text", value=None)
        form = _form([inp])
        assert _get_injectable_inputs(form) == []

    def test_multiple_mixed_inputs(self):
        form = _form([
            _input("username", "text"),
            _input("submit",   "submit"),
            _input("remember", "checkbox"),
            _input("password", "password"),
        ])
        result = _get_injectable_inputs(form)
        names = [i.name for i in result]
        assert "username" in names
        assert "password" in names
        assert "submit"   not in names
        assert "remember" not in names

    def test_empty_form_returns_empty(self):
        form = _form([])
        assert _get_injectable_inputs(form) == []


# ══════════════════════════════════════════════════════════════════════════════
# 4. _build_form_data
# ══════════════════════════════════════════════════════════════════════════════


class TestBuildFormData:
    """Tests for form data dict construction."""

    def test_target_field_receives_payload(self):
        inputs = [_input("q", "text"), _input("lang", "hidden", value="en")]
        data = _build_form_data(inputs, target_field="q", payload="<PAYLOAD>")
        assert data["q"] == "<PAYLOAD>"

    def test_non_target_fields_receive_placeholder(self):
        inputs = [_input("q", "text"), _input("lang", "hidden", value="en")]
        data = _build_form_data(inputs, target_field="q", payload="<PAYLOAD>")
        # "lang" has a default value
        assert data["lang"] == "en"

    def test_non_target_without_default_gets_placeholder_string(self):
        inputs = [_input("q", "text"), _input("other", "text")]
        data = _build_form_data(inputs, target_field="q", payload="<P>")
        assert data["other"] == "webguard_test"

    def test_single_field_form(self):
        inputs = [_input("search", "text")]
        data = _build_form_data(inputs, target_field="search", payload="XSS")
        assert data == {"search": "XSS"}

    def test_all_field_names_present_in_output(self):
        inputs = [_input("a", "text"), _input("b", "text"), _input("c", "text")]
        data = _build_form_data(inputs, target_field="a", payload="P")
        assert set(data.keys()) == {"a", "b", "c"}


# ══════════════════════════════════════════════════════════════════════════════
# 5. _analyse_response
# ══════════════════════════════════════════════════════════════════════════════


class TestAnalyseResponse:
    """Tests for the three-tier reflection detection logic."""

    # ── Vulnerable verdicts ────────────────────────────────────────────────────

    def test_script_tag_reflected_is_vulnerable(self):
        payload = _FIRST_PAYLOAD   # <script>/*WGXSS1*/alert(1)</script>
        marker  = _FIRST_MARKER
        html    = f"<html><body>You searched: {payload}</body></html>"
        verdict, evidence = _analyse_response(html, payload, marker)
        assert verdict == VERDICT_VULNERABLE

    def test_img_onerror_reflected_is_vulnerable(self):
        payload = _SECOND_PAYLOAD  # <img src=x onerror=/*WGXSS2*/alert(1)>
        marker  = _SECOND_MARKER
        html    = f"<html><body>Result: {payload}</body></html>"
        verdict, _ = _analyse_response(html, payload, marker)
        assert verdict == VERDICT_VULNERABLE

    def test_verbatim_payload_in_source_is_vulnerable(self):
        payload = "<script>/*WGXSS1*/alert(1)</script>"
        marker  = "WGXSS1"
        # Payload appears as a raw string in the HTML but not in an obvious tag
        html    = f"<!-- debug: {payload} -->"
        verdict, _ = _analyse_response(html, payload, marker)
        assert verdict == VERDICT_VULNERABLE

    def test_svg_onload_reflected_is_vulnerable(self):
        payload, marker = _PAYLOADS[2]   # <svg onload=/*WGXSS3*/alert(1)>
        html = f"<p>Input: {payload}</p>"
        verdict, _ = _analyse_response(html, payload, marker)
        assert verdict == VERDICT_VULNERABLE

    # ── Possibly Vulnerable verdicts ──────────────────────────────────────────

    def test_encoded_angle_brackets_is_possibly_vulnerable(self):
        payload = _FIRST_PAYLOAD
        marker  = _FIRST_MARKER
        # Server HTML-encodes < and > but echoes the rest
        encoded = payload.replace("<", "&lt;").replace(">", "&gt;")
        html    = f"<p>You searched: {encoded}</p>"
        verdict, evidence = _analyse_response(html, payload, marker)
        assert verdict == VERDICT_POSSIBLY
        assert marker in evidence

    def test_marker_in_plain_text_is_possibly_vulnerable(self):
        payload = _FIRST_PAYLOAD
        marker  = _FIRST_MARKER
        # Marker appears in decoded text but payload is sanitised
        html    = f"<p>Error: invalid input containing {marker}</p>"
        verdict, _ = _analyse_response(html, payload, marker)
        assert verdict == VERDICT_POSSIBLY

    # ── Not Vulnerable verdicts ───────────────────────────────────────────────

    def test_payload_absent_is_not_vulnerable(self):
        payload = _FIRST_PAYLOAD
        marker  = _FIRST_MARKER
        html    = "<html><body><p>Nothing here.</p></body></html>"
        verdict, _ = _analyse_response(html, payload, marker)
        assert verdict == VERDICT_SAFE

    def test_unrelated_script_tag_does_not_trigger_vulnerable(self):
        payload = _FIRST_PAYLOAD
        marker  = _FIRST_MARKER
        # A script tag exists but has no marker
        html    = "<html><head><script>var x=1;</script></head><body>OK</body></html>"
        verdict, _ = _analyse_response(html, payload, marker)
        assert verdict == VERDICT_SAFE

    def test_empty_response_is_not_vulnerable(self):
        verdict, _ = _analyse_response("", _FIRST_PAYLOAD, _FIRST_MARKER)
        assert verdict == VERDICT_SAFE

    # ── Evidence strings ──────────────────────────────────────────────────────

    def test_vulnerable_evidence_is_informative(self):
        payload, marker = _PAYLOADS[0]
        html = f"<body>{payload}</body>"
        _, evidence = _analyse_response(html, payload, marker)
        assert len(evidence) > 10

    def test_safe_evidence_mentions_no_trace(self):
        _, evidence = _analyse_response("<p>OK</p>", _FIRST_PAYLOAD, _FIRST_MARKER)
        assert "no trace" in evidence.lower()


# ══════════════════════════════════════════════════════════════════════════════
# 6. _submit_form
# ══════════════════════════════════════════════════════════════════════════════


class TestSubmitForm:
    """Tests for _submit_form() HTTP layer."""

    def test_get_request_uses_params(self):
        session = _mock_session("<html>result</html>")
        result = _submit_form(ACTION_URL, "get", {"q": "test"}, session, timeout=5)
        session.get.assert_called_once()
        assert result == "<html>result</html>"

    def test_post_request_uses_data(self):
        session = _mock_session("<html>ok</html>")
        result = _submit_form(ACTION_URL, "post", {"q": "test"}, session, timeout=5)
        session.post.assert_called_once()
        assert result == "<html>ok</html>"

    def test_returns_none_on_http_4xx(self):
        session = _mock_session("<html>not found</html>", status_code=404)
        result = _submit_form(ACTION_URL, "get", {}, session, timeout=5)
        assert result is None

    def test_returns_none_on_timeout(self):
        session = MagicMock()
        session.get.side_effect = requests.Timeout()
        result = _submit_form(ACTION_URL, "get", {}, session, timeout=5)
        assert result is None

    def test_returns_none_on_connection_error(self):
        session = MagicMock()
        session.get.side_effect = requests.ConnectionError("refused")
        result = _submit_form(ACTION_URL, "get", {}, session, timeout=5)
        assert result is None

    def test_returns_none_on_5xx(self):
        session = _mock_session("<html>error</html>", status_code=500)
        result = _submit_form(ACTION_URL, "get", {}, session, timeout=5)
        assert result is None

    def test_200_response_returns_html_string(self):
        expected = "<html><body>Hello</body></html>"
        session  = _mock_session(expected)
        result   = _submit_form(ACTION_URL, "get", {"a": "1"}, session, timeout=5)
        assert result == expected


# ══════════════════════════════════════════════════════════════════════════════
# 7. _test_field (per-field orchestration)
# ══════════════════════════════════════════════════════════════════════════════


class TestTestField:
    """Tests for _test_field() — per-field payload iteration."""

    def _injectable(self, name: str = "q") -> List[FormInput]:
        return [_input(name, "text")]

    def test_stops_early_on_vulnerable(self):
        """After a Vulnerable finding, no more payloads should be submitted."""
        payload, marker = _PAYLOADS[0]
        vuln_html = f"<body>{payload}</body>"

        session = _mock_session(vuln_html)
        form    = _form(self._injectable())

        finding = _test_field(
            field_name="q",
            form=form,
            action_url=ACTION_URL,
            injectable_inputs=self._injectable(),
            session=session,
            timeout=5,
        )

        assert finding.verdict == VERDICT_VULNERABLE
        # Only ONE request should have been made (fail-fast)
        assert session.get.call_count == 1

    def test_escalates_from_possibly_to_vulnerable(self):
        """If first payload gives 'Possibly' and second gives 'Vulnerable',
        the final verdict must be 'Vulnerable'."""
        p1, m1 = _PAYLOADS[0]
        p2, m2 = _PAYLOADS[1]

        # First response: marker only (encoded)
        encoded_html = f"<p>{m1}</p>"
        # Second response: raw payload reflection
        vuln_html = f"<body>{p2}</body>"

        session = MagicMock()
        resp1 = MagicMock(); resp1.status_code = 200; resp1.text = encoded_html
        resp2 = MagicMock(); resp2.status_code = 200; resp2.text = vuln_html
        session.get.side_effect = [resp1, resp2]

        form = _form(self._injectable())
        finding = _test_field(
            field_name="q",
            form=form,
            action_url=ACTION_URL,
            injectable_inputs=self._injectable(),
            session=session,
            timeout=5,
        )
        assert finding.verdict == VERDICT_VULNERABLE

    def test_returns_safe_when_no_reflection(self):
        session = _mock_session("<p>Nothing here.</p>")
        form    = _form(self._injectable())

        finding = _test_field(
            field_name="q",
            form=form,
            action_url=ACTION_URL,
            injectable_inputs=self._injectable(),
            session=session,
            timeout=5,
        )
        assert finding.verdict == VERDICT_SAFE

    def test_returns_safe_when_all_requests_fail(self):
        session = MagicMock()
        session.get.side_effect = requests.Timeout()
        form = _form(self._injectable())

        finding = _test_field(
            field_name="q",
            form=form,
            action_url=ACTION_URL,
            injectable_inputs=self._injectable(),
            session=session,
            timeout=5,
        )
        assert finding.verdict == VERDICT_SAFE

    def test_finding_contains_correct_field_name(self):
        session = _mock_session("<p>OK</p>")
        form    = _form([_input("email", "email")])

        finding = _test_field(
            field_name="email",
            form=form,
            action_url=ACTION_URL,
            injectable_inputs=[_input("email", "email")],
            session=session,
            timeout=5,
        )
        assert finding.field_name == "email"

    def test_finding_contains_form_action(self):
        session = _mock_session("<p>OK</p>")
        form    = _form(self._injectable(), action=ACTION_URL)

        finding = _test_field(
            field_name="q",
            form=form,
            action_url=ACTION_URL,
            injectable_inputs=self._injectable(),
            session=session,
            timeout=5,
        )
        assert finding.form_action == ACTION_URL


# ══════════════════════════════════════════════════════════════════════════════
# 8. scan_xss() integration
# ══════════════════════════════════════════════════════════════════════════════


class TestScanXss:
    """Integration tests for the public scan_xss() function."""

    @patch("core.xss_scanner._build_session")
    def test_returns_one_finding_per_injectable_field(self, mock_build):
        mock_build.return_value = _mock_session("<p>Nothing</p>")
        form = _form([
            _input("username", "text"),
            _input("password", "password"),
            _input("submit",   "submit"),   # not injectable
        ])
        findings = scan_xss(form, BASE_URL)
        # submit button excluded → 2 injectable fields → 2 findings
        assert len(findings) == 2

    @patch("core.xss_scanner._build_session")
    def test_returns_empty_for_form_with_no_injectable_fields(self, mock_build):
        mock_build.return_value = _mock_session("<p>OK</p>")
        form = _form([
            _input("submit", "submit"),
            _input("check",  "checkbox"),
        ])
        findings = scan_xss(form, BASE_URL)
        assert findings == []

    @patch("core.xss_scanner._build_session")
    def test_vulnerable_field_severity_is_high(self, mock_build):
        payload, _ = _PAYLOADS[0]
        vuln_html  = f"<body>{payload}</body>"
        mock_build.return_value = _mock_session(vuln_html)

        form     = _form([_input("q", "text")])
        findings = scan_xss(form, BASE_URL)

        assert len(findings) == 1
        assert findings[0].verdict   == VERDICT_VULNERABLE
        assert findings[0].severity  == "high"

    @patch("core.xss_scanner._build_session")
    def test_possibly_vulnerable_field_severity_is_medium(self, mock_build):
        _, marker  = _PAYLOADS[0]
        encoded_html = f"<p>{marker}</p>"   # marker present but no exec context
        mock_build.return_value = _mock_session(encoded_html)

        form     = _form([_input("q", "text")])
        findings = scan_xss(form, BASE_URL)

        assert findings[0].verdict  == VERDICT_POSSIBLY
        assert findings[0].severity == "medium"

    @patch("core.xss_scanner._build_session")
    def test_safe_field_severity_is_info(self, mock_build):
        mock_build.return_value = _mock_session("<p>clean response</p>")
        form     = _form([_input("q", "text")])
        findings = scan_xss(form, BASE_URL)

        assert findings[0].verdict  == VERDICT_SAFE
        assert findings[0].severity == "info"

    @patch("core.xss_scanner._build_session")
    def test_finding_payload_used_is_not_empty_for_vulnerable(self, mock_build):
        payload, _ = _PAYLOADS[0]
        mock_build.return_value = _mock_session(f"<body>{payload}</body>")

        form     = _form([_input("q", "text")])
        findings = scan_xss(form, BASE_URL)

        assert findings[0].payload_used != ""

    @patch("core.xss_scanner._build_session")
    def test_post_form_uses_post_method(self, mock_build):
        session = _mock_session("<p>OK</p>")
        mock_build.return_value = session

        form = _form([_input("q", "text")], method="post")
        scan_xss(form, BASE_URL)

        session.post.assert_called()
        session.get.assert_not_called()

    @patch("core.xss_scanner._build_session")
    def test_get_form_uses_get_method(self, mock_build):
        session = _mock_session("<p>OK</p>")
        mock_build.return_value = session

        form = _form([_input("q", "text")], method="get")
        scan_xss(form, BASE_URL)

        session.get.assert_called()
        session.post.assert_not_called()

    @patch("core.xss_scanner._build_session")
    def test_finding_form_method_matches_form(self, mock_build):
        mock_build.return_value = _mock_session("<p>OK</p>")
        form     = _form([_input("q", "text")], method="post")
        findings = scan_xss(form, BASE_URL)
        assert findings[0].form_method == "post"

    @patch("core.xss_scanner._build_session")
    def test_multiple_vulnerable_fields_all_reported(self, mock_build):
        payload, _ = _PAYLOADS[0]
        mock_build.return_value = _mock_session(f"<body>{payload}</body>")

        form = _form([
            _input("name",  "text"),
            _input("email", "email"),
            _input("query", "search"),
        ])
        findings = scan_xss(form, BASE_URL)

        assert len(findings) == 3
        assert all(f.verdict == VERDICT_VULNERABLE for f in findings)

    @patch("core.xss_scanner._build_session")
    def test_relative_action_resolved_with_base_url(self, mock_build):
        session = _mock_session("<p>OK</p>")
        mock_build.return_value = session

        form = FormInfo(
            page_url=BASE_URL,
            action="/search",           # relative action
            method="get",
            inputs=[_input("q", "text")],
        )
        findings = scan_xss(form, BASE_URL)

        assert findings[0].form_action == "https://example.com/search"
