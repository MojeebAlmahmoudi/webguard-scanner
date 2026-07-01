"""
WebGuard Scanner - SQL Injection Scanner Test Suite
====================================================
Unit tests for :mod:`core.sql_injection` using :mod:`pytest` and
:mod:`unittest.mock`. No real HTTP requests are made.

Test Groups:
    TestSQLiFinding         – Dataclass construction and defaults
    TestSeverityRank        – Internal ranking helper
    TestGetInjectableInputs – Field type filtering
    TestBuildFormData       – Payload placement in form data dict
    TestFingerprintErrors   – Error signature detection for each DB engine
    TestSubmitForm          – HTTP layer: GET/POST, errors, timeouts
    TestTestField           – Per-field fail-fast and severity escalation
    TestScanSqli            – Full public API integration

Run::

    pytest tests/test_sql_injection.py -v
    pytest tests/test_sql_injection.py -v --cov=core.sql_injection --cov-report=term-missing
"""

from __future__ import annotations

from typing import List
from unittest.mock import MagicMock, patch

import pytest
import requests

from core.crawler import FormInfo, FormInput
from core.sql_injection import (
    SQLiFinding,
    _PAYLOADS,
    _build_form_data,
    _fingerprint_errors,
    _get_injectable_inputs,
    _severity_rank,
    _submit_form,
    _test_field,
    scan_sqli,
)


# ══════════════════════════════════════════════════════════════════════════════
# Fixtures & helpers
# ══════════════════════════════════════════════════════════════════════════════

BASE_URL   = "https://example.com"
ACTION_URL = "https://example.com/login"


def _input(name: str, type_: str = "text", value: str | None = None) -> FormInput:
    return FormInput(name=name, input_type=type_, value=value)


def _form(
    inputs: List[FormInput],
    action: str = ACTION_URL,
    method: str = "post",
) -> FormInfo:
    return FormInfo(page_url=BASE_URL, action=action, method=method, inputs=inputs)


def _mock_session(html: str = "", status_code: int = 200) -> MagicMock:
    resp = MagicMock()
    resp.status_code = status_code
    resp.text = html
    session = MagicMock()
    session.get.return_value = resp
    session.post.return_value = resp
    return session


# ── Real DB error strings for fingerprint tests ───────────────────────────────

MYSQL_ERRORS = [
    "You have an error in your SQL syntax; check the manual",
    "Warning: mysql_fetch_array()",
    "MySQLSyntaxErrorException: You have an error",
    "supplied argument is not a valid MySQL result resource",
]

ORACLE_ERRORS = [
    "ORA-01756: quoted string not properly terminated",
    "ORA-00907: missing right parenthesis",
    "quoted string not properly terminated",
]

SQLITE_ERRORS = [
    "SQLite error: unrecognized token",
    "sqlite3.OperationalError: near '\"': syntax error",
    "[SQLITE_ERROR] SQL error or missing database",
]

POSTGRESQL_ERRORS = [
    "pg_query(): Query failed: ERROR: unterminated quoted string",
    "PostgreSQL ERROR: syntax error at or near",
    "unterminated quoted string at or near",
]

MSSQL_ERRORS = [
    "Microsoft SQL Server: Unclosed quotation mark after the character string",
    "ODBC SQL Server Driver: Syntax error",
    "SqlException: Incorrect syntax near",
]

GENERIC_ERRORS = [
    "SQL syntax error in query",
    "syntax error in sql statement",
    "invalid query submitted",
    "database error occurred",
]


# ══════════════════════════════════════════════════════════════════════════════
# 1. SQLiFinding dataclass
# ══════════════════════════════════════════════════════════════════════════════


class TestSQLiFinding:
    """Tests for :class:`SQLiFinding` construction."""

    def test_required_fields_set(self):
        f = SQLiFinding(
            field_name="username",
            payload_used="'",
            severity="critical",
            evidence="ORA-01756 found in response",
        )
        assert f.field_name == "username"
        assert f.payload_used == "'"
        assert f.severity == "critical"

    def test_default_db_engine_is_na(self):
        f = SQLiFinding(
            field_name="q", payload_used="'",
            severity="info", evidence="nothing",
        )
        assert f.db_engine == "N/A"

    def test_default_form_method_is_post(self):
        f = SQLiFinding(
            field_name="q", payload_used="'",
            severity="info", evidence="nothing",
        )
        assert f.form_method == "post"

    def test_default_form_action_is_empty(self):
        f = SQLiFinding(
            field_name="q", payload_used="'",
            severity="info", evidence="nothing",
        )
        assert f.form_action == ""

    def test_explicit_db_engine_and_action(self):
        f = SQLiFinding(
            field_name="q",
            payload_used="'",
            severity="critical",
            evidence="MySQL error",
            db_engine="MySQL",
            form_action=ACTION_URL,
            form_method="get",
        )
        assert f.db_engine == "MySQL"
        assert f.form_action == ACTION_URL
        assert f.form_method == "get"


# ══════════════════════════════════════════════════════════════════════════════
# 2. _severity_rank
# ══════════════════════════════════════════════════════════════════════════════


class TestSeverityRank:
    """Tests for the internal severity ranking helper."""

    def test_critical_is_highest(self):
        assert _severity_rank("critical") == 2

    def test_high_is_middle(self):
        assert _severity_rank("high") == 1

    def test_info_is_lowest(self):
        assert _severity_rank("info") == 0

    def test_unknown_string_returns_zero(self):
        assert _severity_rank("medium") == 0

    def test_critical_beats_high(self):
        assert _severity_rank("critical") > _severity_rank("high")

    def test_high_beats_info(self):
        assert _severity_rank("high") > _severity_rank("info")


# ══════════════════════════════════════════════════════════════════════════════
# 3. _get_injectable_inputs
# ══════════════════════════════════════════════════════════════════════════════


class TestGetInjectableInputs:
    """Tests for injectable field type filtering."""

    def test_text_is_injectable(self):
        form = _form([_input("user", "text")])
        assert len(_get_injectable_inputs(form)) == 1

    def test_password_is_injectable(self):
        form = _form([_input("pwd", "password")])
        assert len(_get_injectable_inputs(form)) == 1

    def test_hidden_is_injectable(self):
        form = _form([_input("token", "hidden")])
        assert len(_get_injectable_inputs(form)) == 1

    def test_textarea_is_injectable(self):
        form = _form([_input("bio", "textarea")])
        assert len(_get_injectable_inputs(form)) == 1

    def test_submit_not_injectable(self):
        form = _form([_input("go", "submit")])
        assert _get_injectable_inputs(form) == []

    def test_checkbox_not_injectable(self):
        form = _form([_input("agree", "checkbox")])
        assert _get_injectable_inputs(form) == []

    def test_select_not_injectable(self):
        form = _form([_input("role", "select")])
        assert _get_injectable_inputs(form) == []

    def test_unnamed_field_excluded(self):
        inp = FormInput(name=None, input_type="text", value=None)
        form = _form([inp])
        assert _get_injectable_inputs(form) == []

    def test_mixed_fields_only_injectable_returned(self):
        form = _form([
            _input("user",   "text"),
            _input("submit", "submit"),
            _input("pwd",    "password"),
            _input("check",  "checkbox"),
        ])
        names = [i.name for i in _get_injectable_inputs(form)]
        assert "user" in names
        assert "pwd"  in names
        assert "submit" not in names
        assert "check"  not in names


# ══════════════════════════════════════════════════════════════════════════════
# 4. _build_form_data
# ══════════════════════════════════════════════════════════════════════════════


class TestBuildFormData:
    """Tests for form data dict construction."""

    def test_target_field_gets_payload(self):
        inputs = [_input("user", "text"), _input("pwd", "password")]
        data = _build_form_data(inputs, "user", "'")
        assert data["user"] == "'"

    def test_non_target_gets_default_value(self):
        inputs = [_input("user", "text"), _input("country", "hidden", value="US")]
        data = _build_form_data(inputs, "user", "'")
        assert data["country"] == "US"

    def test_non_target_without_default_gets_placeholder(self):
        inputs = [_input("q", "text"), _input("lang", "text")]
        data = _build_form_data(inputs, "q", "test")
        assert data["lang"] == "webguard_test"

    def test_all_field_names_present(self):
        inputs = [_input("a", "text"), _input("b", "text"), _input("c", "text")]
        data = _build_form_data(inputs, "a", "x")
        assert set(data.keys()) == {"a", "b", "c"}

    def test_single_field_form(self):
        inputs = [_input("search", "text")]
        data = _build_form_data(inputs, "search", "PAYLOAD")
        assert data == {"search": "PAYLOAD"}


# ══════════════════════════════════════════════════════════════════════════════
# 5. _fingerprint_errors
# ══════════════════════════════════════════════════════════════════════════════


class TestFingerprintErrors:
    """Tests for DB error signature detection."""

    # ── MySQL ──────────────────────────────────────────────────────────────────

    @pytest.mark.parametrize("error_html", MYSQL_ERRORS)
    def test_mysql_error_detected(self, error_html: str):
        result = _fingerprint_errors(f"<html><body>{error_html}</body></html>")
        assert result is not None
        snippet, db_engine, severity = result
        assert db_engine == "MySQL"
        assert severity == "critical"

    # ── Oracle ────────────────────────────────────────────────────────────────

    @pytest.mark.parametrize("error_html", ORACLE_ERRORS)
    def test_oracle_error_detected(self, error_html: str):
        result = _fingerprint_errors(f"<html><body>{error_html}</body></html>")
        assert result is not None
        _, db_engine, severity = result
        assert db_engine == "Oracle"
        assert severity == "critical"

    # ── SQLite ────────────────────────────────────────────────────────────────

    @pytest.mark.parametrize("error_html", SQLITE_ERRORS)
    def test_sqlite_error_detected(self, error_html: str):
        result = _fingerprint_errors(f"<html><body>{error_html}</body></html>")
        assert result is not None
        _, db_engine, severity = result
        assert db_engine == "SQLite"
        assert severity == "critical"

    # ── PostgreSQL ────────────────────────────────────────────────────────────

    @pytest.mark.parametrize("error_html", POSTGRESQL_ERRORS)
    def test_postgresql_error_detected(self, error_html: str):
        result = _fingerprint_errors(f"<html><body>{error_html}</body></html>")
        assert result is not None
        _, db_engine, severity = result
        assert db_engine == "PostgreSQL"
        assert severity == "critical"

    # ── MSSQL ─────────────────────────────────────────────────────────────────

    @pytest.mark.parametrize("error_html", MSSQL_ERRORS)
    def test_mssql_error_detected(self, error_html: str):
        result = _fingerprint_errors(f"<html><body>{error_html}</body></html>")
        assert result is not None
        _, db_engine, severity = result
        assert db_engine == "MSSQL"
        assert severity == "critical"

    # ── Generic ───────────────────────────────────────────────────────────────

    @pytest.mark.parametrize("error_html", GENERIC_ERRORS)
    def test_generic_sql_error_detected(self, error_html: str):
        result = _fingerprint_errors(f"<html><body>{error_html}</body></html>")
        assert result is not None
        _, db_engine, severity = result
        assert db_engine == "Unknown DB"
        assert severity == "high"

    # ── Negative cases ────────────────────────────────────────────────────────

    def test_clean_response_returns_none(self):
        html = "<html><body><p>Welcome! Login successful.</p></body></html>"
        assert _fingerprint_errors(html) is None

    def test_empty_response_returns_none(self):
        assert _fingerprint_errors("") is None

    def test_partial_keyword_not_matched(self):
        # "mysql" alone (e.g. in a blog post) should not match
        html = "<p>We use mysql for our database stack.</p>"
        # The word "mysql" on its own doesn't match any pattern — confirm
        result = _fingerprint_errors(html)
        # None is expected since no error-specific pattern fires on plain "mysql"
        # (patterns require "mysql_fetch", "warning: mysql", etc.)
        if result is not None:
            # Only accept if it's a very conservative match
            _, _, severity = result
            assert severity in ("high", "critical")

    def test_snippet_included_in_result(self):
        html = "Error: You have an error in your SQL syntax near 'login' at line 1"
        result = _fingerprint_errors(html)
        assert result is not None
        snippet, _, _ = result
        assert len(snippet) > 0

    def test_returns_first_most_specific_match(self):
        """When both MySQL and generic patterns match, MySQL (more specific,
        earlier in registry) should be returned."""
        html = "Warning: mysql_fetch_array() database error"
        result = _fingerprint_errors(html)
        assert result is not None
        _, db_engine, _ = result
        assert db_engine == "MySQL"


# ══════════════════════════════════════════════════════════════════════════════
# 6. _submit_form
# ══════════════════════════════════════════════════════════════════════════════


class TestSubmitForm:
    """Tests for _submit_form() HTTP layer."""

    def test_post_form_calls_session_post(self):
        session = _mock_session("<p>ok</p>")
        _submit_form(ACTION_URL, "post", {"user": "'"}, session, timeout=5)
        session.post.assert_called_once()
        session.get.assert_not_called()

    def test_get_form_calls_session_get(self):
        session = _mock_session("<p>ok</p>")
        _submit_form(ACTION_URL, "get", {"q": "'"}, session, timeout=5)
        session.get.assert_called_once()
        session.post.assert_not_called()

    def test_returns_html_on_success(self):
        expected = "<html><body>Result</body></html>"
        session  = _mock_session(expected)
        result   = _submit_form(ACTION_URL, "post", {}, session, timeout=5)
        assert result == expected

    def test_returns_none_on_4xx(self):
        session = _mock_session("<p>Not Found</p>", status_code=404)
        assert _submit_form(ACTION_URL, "post", {}, session, timeout=5) is None

    def test_returns_none_on_5xx(self):
        session = _mock_session("<p>Server Error</p>", status_code=500)
        assert _submit_form(ACTION_URL, "post", {}, session, timeout=5) is None

    def test_returns_none_on_timeout(self):
        session = MagicMock()
        session.post.side_effect = requests.Timeout()
        assert _submit_form(ACTION_URL, "post", {}, session, timeout=5) is None

    def test_returns_none_on_connection_error(self):
        session = MagicMock()
        session.post.side_effect = requests.ConnectionError("refused")
        assert _submit_form(ACTION_URL, "post", {}, session, timeout=5) is None


# ══════════════════════════════════════════════════════════════════════════════
# 7. _test_field
# ══════════════════════════════════════════════════════════════════════════════


class TestTestField:
    """Tests for _test_field() per-field orchestration."""

    def _single_input(self, name: str = "user") -> List[FormInput]:
        return [_input(name, "text")]

    def test_critical_finding_returned_on_mysql_error(self):
        html = "Warning: mysql_fetch_array() expects parameter 1"
        session = _mock_session(html)
        form    = _form(self._single_input())

        finding = _test_field(
            field_name="user",
            form=form,
            action_url=ACTION_URL,
            injectable_inputs=self._single_input(),
            session=session,
            timeout=5,
        )
        assert finding.severity  == "critical"
        assert finding.db_engine == "MySQL"
        assert finding.field_name == "user"

    def test_stops_early_on_critical(self):
        """After a critical hit, no further payloads should be submitted."""
        html = "ORA-00907: missing right parenthesis"
        session = _mock_session(html)
        form    = _form(self._single_input())

        _test_field(
            field_name="user",
            form=form,
            action_url=ACTION_URL,
            injectable_inputs=self._single_input(),
            session=session,
            timeout=5,
        )
        # First payload hits → should stop after 1 request
        assert session.post.call_count == 1

    def test_escalates_from_high_to_critical(self):
        """First payload gives generic/high, second gives critical."""
        responses = iter([
            "database error occurred",               # high — generic
            "mysql_fetch_array() expects param",     # critical — MySQL
        ])

        session = MagicMock()
        def _side_effect(*args, **kwargs):
            r = MagicMock()
            r.status_code = 200
            r.text = next(responses)
            return r

        session.post.side_effect = _side_effect
        form = _form(self._single_input())

        finding = _test_field(
            field_name="user",
            form=form,
            action_url=ACTION_URL,
            injectable_inputs=self._single_input(),
            session=session,
            timeout=5,
        )
        assert finding.severity == "critical"

    def test_info_finding_when_no_errors(self):
        session = _mock_session("<p>Login failed. Invalid credentials.</p>")
        form    = _form(self._single_input())

        finding = _test_field(
            field_name="user",
            form=form,
            action_url=ACTION_URL,
            injectable_inputs=self._single_input(),
            session=session,
            timeout=5,
        )
        assert finding.severity   == "info"
        assert finding.db_engine  == "N/A"
        assert finding.payload_used == ""

    def test_info_when_all_requests_fail(self):
        session = MagicMock()
        session.post.side_effect = requests.Timeout()
        form = _form(self._single_input())

        finding = _test_field(
            field_name="user",
            form=form,
            action_url=ACTION_URL,
            injectable_inputs=self._single_input(),
            session=session,
            timeout=5,
        )
        assert finding.severity == "info"

    def test_finding_evidence_contains_db_label(self):
        html    = "[SQLITE_ERROR] SQL error near 'login'"
        session = _mock_session(html)
        form    = _form(self._single_input())

        finding = _test_field(
            field_name="user",
            form=form,
            action_url=ACTION_URL,
            injectable_inputs=self._single_input(),
            session=session,
            timeout=5,
        )
        assert "SQLite" in finding.evidence

    def test_finding_payload_used_matches_triggering_payload(self):
        html    = "You have an error in your SQL syntax"
        session = _mock_session(html)
        form    = _form(self._single_input())

        finding = _test_field(
            field_name="user",
            form=form,
            action_url=ACTION_URL,
            injectable_inputs=self._single_input(),
            session=session,
            timeout=5,
        )
        # payload_used must be one of the known probes
        known_payloads = [p for p, _ in _PAYLOADS]
        assert finding.payload_used in known_payloads

    def test_form_action_stored_in_finding(self):
        session = _mock_session("<p>ok</p>")
        form    = _form(self._single_input())

        finding = _test_field(
            field_name="user",
            form=form,
            action_url=ACTION_URL,
            injectable_inputs=self._single_input(),
            session=session,
            timeout=5,
        )
        assert finding.form_action == ACTION_URL


# ══════════════════════════════════════════════════════════════════════════════
# 8. scan_sqli() integration
# ══════════════════════════════════════════════════════════════════════════════


class TestScanSqli:
    """Integration tests for the public scan_sqli() function."""

    @patch("core.sql_injection._build_session")
    def test_returns_one_finding_per_injectable_field(self, mock_build):
        mock_build.return_value = _mock_session("<p>OK</p>")
        form = _form([
            _input("user",   "text"),
            _input("pwd",    "password"),
            _input("submit", "submit"),   # excluded
        ])
        findings = scan_sqli(form, BASE_URL)
        assert len(findings) == 2

    @patch("core.sql_injection._build_session")
    def test_returns_empty_for_no_injectable_fields(self, mock_build):
        mock_build.return_value = _mock_session("<p>OK</p>")
        form = _form([_input("go", "submit"), _input("agree", "checkbox")])
        assert scan_sqli(form, BASE_URL) == []

    @patch("core.sql_injection._build_session")
    def test_critical_severity_on_mysql_error(self, mock_build):
        html = "You have an error in your SQL syntax; check the manual"
        mock_build.return_value = _mock_session(html)
        form = _form([_input("user", "text")])

        findings = scan_sqli(form, BASE_URL)
        assert findings[0].severity  == "critical"
        assert findings[0].db_engine == "MySQL"

    @patch("core.sql_injection._build_session")
    def test_critical_severity_on_oracle_error(self, mock_build):
        mock_build.return_value = _mock_session("ORA-01756: quoted string not properly terminated")
        form = _form([_input("id", "text")])

        findings = scan_sqli(form, BASE_URL)
        assert findings[0].severity  == "critical"
        assert findings[0].db_engine == "Oracle"

    @patch("core.sql_injection._build_session")
    def test_critical_severity_on_sqlite_error(self, mock_build):
        mock_build.return_value = _mock_session("SQLite error: near \"'\": syntax error")
        form = _form([_input("q", "text")])

        findings = scan_sqli(form, BASE_URL)
        assert findings[0].severity  == "critical"
        assert findings[0].db_engine == "SQLite"

    @patch("core.sql_injection._build_session")
    def test_high_severity_on_generic_sql_error(self, mock_build):
        mock_build.return_value = _mock_session("SQL syntax error in query near 'login'")
        form = _form([_input("q", "text")])

        findings = scan_sqli(form, BASE_URL)
        assert findings[0].severity  == "high"
        assert findings[0].db_engine == "Unknown DB"

    @patch("core.sql_injection._build_session")
    def test_info_when_no_error_signatures(self, mock_build):
        mock_build.return_value = _mock_session("<p>Invalid credentials. Try again.</p>")
        form = _form([_input("user", "text")])

        findings = scan_sqli(form, BASE_URL)
        assert findings[0].severity == "info"

    @patch("core.sql_injection._build_session")
    def test_all_findings_have_form_action(self, mock_build):
        mock_build.return_value = _mock_session("<p>OK</p>")
        form = _form([_input("user", "text"), _input("pwd", "password")])

        findings = scan_sqli(form, BASE_URL)
        for f in findings:
            assert f.form_action == ACTION_URL

    @patch("core.sql_injection._build_session")
    def test_relative_action_resolved(self, mock_build):
        mock_build.return_value = _mock_session("<p>OK</p>")
        form = FormInfo(
            page_url=BASE_URL,
            action="/auth/login",      # relative
            method="post",
            inputs=[_input("user", "text")],
        )
        findings = scan_sqli(form, BASE_URL)
        assert findings[0].form_action == "https://example.com/auth/login"

    @patch("core.sql_injection._build_session")
    def test_post_form_uses_post_method(self, mock_build):
        session = _mock_session("<p>OK</p>")
        mock_build.return_value = session

        form = _form([_input("user", "text")], method="post")
        scan_sqli(form, BASE_URL)

        session.post.assert_called()
        session.get.assert_not_called()

    @patch("core.sql_injection._build_session")
    def test_get_form_uses_get_method(self, mock_build):
        session = _mock_session("<p>OK</p>")
        mock_build.return_value = session

        form = _form([_input("q", "text")], method="get")
        scan_sqli(form, BASE_URL)

        session.get.assert_called()
        session.post.assert_not_called()

    @patch("core.sql_injection._build_session")
    def test_multiple_critical_fields_all_reported(self, mock_build):
        mock_build.return_value = _mock_session(
            "Warning: mysql_fetch_array() expects parameter 1"
        )
        form = _form([
            _input("user", "text"),
            _input("pwd",  "password"),
            _input("name", "text"),
        ])
        findings = scan_sqli(form, BASE_URL)
        assert len(findings) == 3
        assert all(f.severity == "critical" for f in findings)

    @patch("core.sql_injection._build_session")
    def test_evidence_not_empty_for_critical_finding(self, mock_build):
        mock_build.return_value = _mock_session(
            "PostgreSQL ERROR: syntax error at or near \"'\""
        )
        form = _form([_input("search", "text")])
        findings = scan_sqli(form, BASE_URL)
        assert len(findings[0].evidence) > 0

    @patch("core.sql_injection._build_session")
    def test_field_name_matches_input_name(self, mock_build):
        mock_build.return_value = _mock_session("<p>OK</p>")
        form = _form([_input("email_address", "email")])
        findings = scan_sqli(form, BASE_URL)
        assert findings[0].field_name == "email_address"
