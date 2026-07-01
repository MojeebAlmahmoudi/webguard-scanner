"""
WebGuard Scanner - Crawler Test Suite
=======================================
Unit tests for :mod:`core.crawler` using :mod:`pytest` and
:mod:`unittest.mock` to intercept all HTTP traffic — no real network
requests are made during testing.

Test Groups:
    - URL normalisation helpers
    - Internal-domain filtering
    - robots.txt enforcement
    - Link extraction
    - Form extraction (inputs / textarea / select)
    - Full crawl integration (BFS depth, rate limiting, dedup)
    - Error handling (timeout, connection error, non-HTML, HTTP 4xx/5xx)

Run::

    pytest tests/test_crawler.py -v
    pytest tests/test_crawler.py -v --cov=core.crawler --cov-report=term-missing
"""

from __future__ import annotations

from typing import Dict
from unittest.mock import MagicMock, patch

import pytest
import requests

from core.crawler import (
    CrawlResult,
    FormInfo,
    FormInput,
    _extract_forms,
    _extract_links,
    _is_internal,
    _normalize_url,
    crawl,
)
from bs4 import BeautifulSoup


# ══════════════════════════════════════════════════════════════════════════════
# Fixtures & helpers
# ══════════════════════════════════════════════════════════════════════════════


BASE_URL = "https://example.com"
BASE_ORIGIN = "https://example.com"


def _soup(html: str) -> BeautifulSoup:
    """Return a BeautifulSoup object for *html*."""
    return BeautifulSoup(html, "html.parser")


def _make_response(
    text: str = "",
    status_code: int = 200,
    content_type: str = "text/html; charset=utf-8",
    url: str = BASE_URL,
) -> MagicMock:
    """Build a minimal mock :class:`requests.Response`."""
    resp = MagicMock()
    resp.text = text
    resp.status_code = status_code
    resp.ok = status_code < 400
    resp.headers = {"Content-Type": content_type}
    resp.url = url
    return resp


# Simple HTML pages used across multiple tests
HOME_HTML = """
<html>
<body>
  <a href="/about">About</a>
  <a href="/contact">Contact</a>
  <a href="https://external.com/page">External</a>
  <form action="/login" method="POST">
    <input name="username" type="text">
    <input name="password" type="password">
    <input type="submit" value="Login">
  </form>
</body>
</html>
"""

ABOUT_HTML = """
<html>
<body>
  <a href="/">Home</a>
  <a href="/team">Team</a>
</body>
</html>
"""

EMPTY_HTML = "<html><body></body></html>"


# ══════════════════════════════════════════════════════════════════════════════
# 1. Helper: _normalize_url
# ══════════════════════════════════════════════════════════════════════════════


class TestNormalizeUrl:
    """Tests for the _normalize_url() helper."""

    def test_strips_fragment(self):
        assert _normalize_url("https://example.com/page#section") == "https://example.com/page"

    def test_no_fragment_unchanged(self):
        assert _normalize_url("https://example.com/page") == "https://example.com/page"

    def test_preserves_query_string(self):
        url = "https://example.com/search?q=test"
        assert _normalize_url(url) == url

    def test_empty_fragment_stripped(self):
        assert _normalize_url("https://example.com/#") == "https://example.com/"

    def test_preserves_path_trailing_slash(self):
        url = "https://example.com/about/"
        assert _normalize_url(url) == url


# ══════════════════════════════════════════════════════════════════════════════
# 2. Helper: _is_internal
# ══════════════════════════════════════════════════════════════════════════════


class TestIsInternal:
    """Tests for the _is_internal() domain filter."""

    def test_same_origin_is_internal(self):
        assert _is_internal("https://example.com/about", BASE_ORIGIN) is True

    def test_different_domain_is_external(self):
        assert _is_internal("https://evil.com/page", BASE_ORIGIN) is False

    def test_subdomain_is_external(self):
        assert _is_internal("https://sub.example.com/page", BASE_ORIGIN) is False

    def test_different_scheme_is_external(self):
        assert _is_internal("http://example.com/page", "https://example.com") is False

    def test_same_origin_with_query_is_internal(self):
        assert _is_internal("https://example.com/search?q=1", BASE_ORIGIN) is True


# ══════════════════════════════════════════════════════════════════════════════
# 3. Helper: _extract_links
# ══════════════════════════════════════════════════════════════════════════════


class TestExtractLinks:
    """Tests for the _extract_links() parser."""

    def test_returns_internal_links(self):
        soup = _soup('<a href="/about">About</a><a href="/contact">Contact</a>')
        links = _extract_links(soup, BASE_URL, BASE_ORIGIN)
        assert "https://example.com/about" in links
        assert "https://example.com/contact" in links

    def test_ignores_external_links(self):
        soup = _soup('<a href="https://external.com/page">External</a>')
        links = _extract_links(soup, BASE_URL, BASE_ORIGIN)
        assert links == []

    def test_ignores_javascript_hrefs(self):
        soup = _soup('<a href="javascript:void(0)">Click</a>')
        assert _extract_links(soup, BASE_URL, BASE_ORIGIN) == []

    def test_ignores_mailto_hrefs(self):
        soup = _soup('<a href="mailto:admin@example.com">Email</a>')
        assert _extract_links(soup, BASE_URL, BASE_ORIGIN) == []

    def test_ignores_tel_hrefs(self):
        soup = _soup('<a href="tel:+1234567890">Call</a>')
        assert _extract_links(soup, BASE_URL, BASE_ORIGIN) == []

    def test_ignores_fragment_only_hrefs(self):
        soup = _soup('<a href="#section">Skip</a>')
        assert _extract_links(soup, BASE_URL, BASE_ORIGIN) == []

    def test_resolves_relative_links(self):
        soup = _soup('<a href="page">Page</a>')
        links = _extract_links(soup, "https://example.com/dir/", BASE_ORIGIN)
        assert "https://example.com/dir/page" in links

    def test_no_links_returns_empty(self):
        soup = _soup("<p>No links here.</p>")
        assert _extract_links(soup, BASE_URL, BASE_ORIGIN) == []


# ══════════════════════════════════════════════════════════════════════════════
# 4. Helper: _extract_forms
# ══════════════════════════════════════════════════════════════════════════════


class TestExtractForms:
    """Tests for the _extract_forms() parser."""

    def test_extracts_form_action_and_method(self):
        soup = _soup('<form action="/login" method="POST"><input name="u"></form>')
        result = CrawlResult()
        _extract_forms(soup, BASE_URL, result)
        assert len(result.forms) == 1
        form: FormInfo = result.forms[0]
        assert form.action == "https://example.com/login"
        assert form.method == "post"
        assert form.page_url == BASE_URL

    def test_defaults_method_to_get(self):
        soup = _soup('<form action="/search"><input name="q"></form>')
        result = CrawlResult()
        _extract_forms(soup, BASE_URL, result)
        assert result.forms[0].method == "get"

    def test_resolves_relative_action(self):
        soup = _soup('<form action="login"><input name="u"></form>')
        result = CrawlResult()
        _extract_forms(soup, "https://example.com/auth/", result)
        assert result.forms[0].action == "https://example.com/auth/login"

    def test_extracts_input_fields(self):
        html = """
        <form action="/submit" method="post">
            <input name="username" type="text" value="admin">
            <input name="password" type="password">
            <input type="submit" value="Go">
        </form>
        """
        result = CrawlResult()
        _extract_forms(_soup(html), BASE_URL, result)
        inputs = result.forms[0].inputs
        names = [i.name for i in inputs]
        assert "username" in names
        assert "password" in names

    def test_extracts_textarea_field(self):
        html = '<form action="/msg" method="post"><textarea name="body">Hello</textarea></form>'
        result = CrawlResult()
        _extract_forms(_soup(html), BASE_URL, result)
        inputs = result.forms[0].inputs
        assert any(i.input_type == "textarea" and i.name == "body" for i in inputs)

    def test_extracts_select_field(self):
        html = '<form action="/f" method="post"><select name="role"><option>admin</option></select></form>'
        result = CrawlResult()
        _extract_forms(_soup(html), BASE_URL, result)
        inputs = result.forms[0].inputs
        assert any(i.input_type == "select" and i.name == "role" for i in inputs)

    def test_multiple_forms_on_page(self):
        html = """
        <form action="/a" method="get"><input name="x"></form>
        <form action="/b" method="post"><input name="y"></form>
        """
        result = CrawlResult()
        _extract_forms(_soup(html), BASE_URL, result)
        assert len(result.forms) == 2

    def test_form_with_no_action_uses_page_url(self):
        soup = _soup('<form method="post"><input name="q"></form>')
        result = CrawlResult()
        _extract_forms(soup, BASE_URL, result)
        # Empty action resolves to the current page URL
        assert result.forms[0].action == BASE_URL

    def test_no_forms_returns_empty(self):
        result = CrawlResult()
        _extract_forms(_soup("<p>No forms</p>"), BASE_URL, result)
        assert result.forms == []


# ══════════════════════════════════════════════════════════════════════════════
# 5. Full crawl() integration tests
# ══════════════════════════════════════════════════════════════════════════════


class TestCrawl:
    """Integration tests for the public crawl() function.

    All HTTP calls are intercepted via unittest.mock to avoid real network
    traffic. The rate-limit sleep is also mocked to keep tests fast.
    """

    # ── helpers ───────────────────────────────────────────────────────────────

    @staticmethod
    def _session_get_side_effect(pages: Dict[str, str]):
        """Return a side_effect callable that maps URLs to mock responses."""

        def _get(url: str, **kwargs):
            if url.endswith("/robots.txt"):
                return _make_response("", status_code=404)
            text = pages.get(url, "")
            if text == "__TIMEOUT__":
                raise requests.Timeout()
            if text == "__CONN_ERROR__":
                raise requests.ConnectionError("Connection refused")
            status = 200 if text else 404
            return _make_response(text, status_code=status)

        return _get

    # ── tests ─────────────────────────────────────────────────────────────────

    @patch("core.crawler.time.sleep", return_value=None)
    @patch("core.crawler._build_session")
    def test_single_page_no_links(self, mock_build_session, mock_sleep):
        """Crawling a page with no links should return only the base URL."""
        session = MagicMock()
        mock_build_session.return_value = session
        pages = {BASE_URL: EMPTY_HTML}
        session.get.side_effect = self._session_get_side_effect(pages)

        result = crawl(BASE_URL, max_depth=2, respect_robots=False, rate_limit=0)

        assert BASE_URL in result.urls
        assert result.forms == []
        assert result.errors == {}

    @patch("core.crawler.time.sleep", return_value=None)
    @patch("core.crawler._build_session")
    def test_follows_internal_links(self, mock_build_session, mock_sleep):
        """Crawler must follow internal links up to max_depth."""
        session = MagicMock()
        mock_build_session.return_value = session
        pages = {
            BASE_URL: HOME_HTML,
            "https://example.com/about": ABOUT_HTML,
            "https://example.com/contact": EMPTY_HTML,
        }
        session.get.side_effect = self._session_get_side_effect(pages)

        result = crawl(BASE_URL, max_depth=1, respect_robots=False, rate_limit=0)

        assert BASE_URL in result.urls
        assert "https://example.com/about" in result.urls
        assert "https://example.com/contact" in result.urls

    @patch("core.crawler.time.sleep", return_value=None)
    @patch("core.crawler._build_session")
    def test_does_not_follow_external_links(self, mock_build_session, mock_sleep):
        """External links must never be visited."""
        session = MagicMock()
        mock_build_session.return_value = session
        pages = {BASE_URL: HOME_HTML}
        session.get.side_effect = self._session_get_side_effect(pages)

        result = crawl(BASE_URL, max_depth=2, respect_robots=False, rate_limit=0)

        visited = set(result.urls) | set(result.errors.keys())
        assert not any("external.com" in u for u in visited)

    @patch("core.crawler.time.sleep", return_value=None)
    @patch("core.crawler._build_session")
    def test_deduplicates_visited_urls(self, mock_build_session, mock_sleep):
        """Each URL should be visited exactly once regardless of how many pages link to it."""
        html_with_dups = """
        <a href="/about">About</a>
        <a href="/about">About again</a>
        <a href="/about">About third</a>
        """
        session = MagicMock()
        mock_build_session.return_value = session
        pages = {
            BASE_URL: html_with_dups,
            "https://example.com/about": EMPTY_HTML,
        }
        session.get.side_effect = self._session_get_side_effect(pages)

        result = crawl(BASE_URL, max_depth=1, respect_robots=False, rate_limit=0)

        assert result.urls.count("https://example.com/about") == 1

    @patch("core.crawler.time.sleep", return_value=None)
    @patch("core.crawler._build_session")
    def test_respects_max_depth(self, mock_build_session, mock_sleep):
        """Links beyond max_depth must not be followed."""
        session = MagicMock()
        mock_build_session.return_value = session
        pages = {
            BASE_URL: HOME_HTML,                           # depth 0
            "https://example.com/about": ABOUT_HTML,      # depth 1
            "https://example.com/team": EMPTY_HTML,       # depth 2 — should NOT visit at max_depth=1
        }
        session.get.side_effect = self._session_get_side_effect(pages)

        result = crawl(BASE_URL, max_depth=1, respect_robots=False, rate_limit=0)

        assert "https://example.com/team" not in result.urls

    @patch("core.crawler.time.sleep", return_value=None)
    @patch("core.crawler._build_session")
    def test_extracts_forms(self, mock_build_session, mock_sleep):
        """Forms found on crawled pages must appear in result.forms."""
        session = MagicMock()
        mock_build_session.return_value = session
        pages = {BASE_URL: HOME_HTML}
        session.get.side_effect = self._session_get_side_effect(pages)

        result = crawl(BASE_URL, max_depth=0, respect_robots=False, rate_limit=0)

        assert len(result.forms) == 1
        form = result.forms[0]
        assert form.action == "https://example.com/login"
        assert form.method == "post"

    @patch("core.crawler.time.sleep", return_value=None)
    @patch("core.crawler._build_session")
    def test_records_timeout_error(self, mock_build_session, mock_sleep):
        """A request timeout must be recorded in result.errors."""
        session = MagicMock()
        mock_build_session.return_value = session
        pages = {BASE_URL: "__TIMEOUT__"}
        session.get.side_effect = self._session_get_side_effect(pages)

        result = crawl(BASE_URL, max_depth=0, respect_robots=False, rate_limit=0)

        assert BASE_URL in result.errors
        assert "timed out" in result.errors[BASE_URL].lower()

    @patch("core.crawler.time.sleep", return_value=None)
    @patch("core.crawler._build_session")
    def test_records_connection_error(self, mock_build_session, mock_sleep):
        """A connection error must be recorded in result.errors."""
        session = MagicMock()
        mock_build_session.return_value = session
        pages = {BASE_URL: "__CONN_ERROR__"}
        session.get.side_effect = self._session_get_side_effect(pages)

        result = crawl(BASE_URL, max_depth=0, respect_robots=False, rate_limit=0)

        assert BASE_URL in result.errors
        assert "connection" in result.errors[BASE_URL].lower()

    @patch("core.crawler.time.sleep", return_value=None)
    @patch("core.crawler._build_session")
    def test_skips_non_html_responses(self, mock_build_session, mock_sleep):
        """Non-HTML pages (e.g. PDF) must not be parsed or added to urls."""
        session = MagicMock()
        mock_build_session.return_value = session

        def _get(url, **kwargs):
            if url.endswith("/robots.txt"):
                return _make_response("", status_code=404)
            return _make_response("binary", content_type="application/pdf")

        session.get.side_effect = _get

        result = crawl(BASE_URL, max_depth=0, respect_robots=False, rate_limit=0)

        assert BASE_URL not in result.urls
        assert result.errors == {}

    @patch("core.crawler.time.sleep", return_value=None)
    @patch("core.crawler._build_session")
    def test_skips_http_error_pages(self, mock_build_session, mock_sleep):
        """HTTP 4xx/5xx pages must be recorded as errors and not added to urls."""
        session = MagicMock()
        mock_build_session.return_value = session

        def _get(url, **kwargs):
            if url.endswith("/robots.txt"):
                return _make_response("", status_code=404)
            return _make_response("Not Found", status_code=404)

        session.get.side_effect = _get

        result = crawl(BASE_URL, max_depth=0, respect_robots=False, rate_limit=0)

        assert BASE_URL not in result.urls
        assert BASE_URL in result.errors

    @patch("core.crawler.time.sleep", return_value=None)
    @patch("core.crawler._build_session")
    def test_robots_txt_blocks_url(self, mock_build_session, mock_sleep):
        """URLs disallowed by robots.txt must not be visited."""
        session = MagicMock()
        mock_build_session.return_value = session

        robots_txt = "User-agent: *\nDisallow: /private/\n"

        html_with_private = '<a href="/private/data">Private</a>'

        def _get(url, **kwargs):
            if url.endswith("/robots.txt"):
                return _make_response(robots_txt, status_code=200)
            if "private" in url:
                return _make_response(EMPTY_HTML)
            return _make_response(html_with_private)

        session.get.side_effect = _get

        result = crawl(BASE_URL, max_depth=1, respect_robots=True, rate_limit=0)

        assert not any("private" in u for u in result.urls)

    def test_invalid_base_url_raises_value_error(self):
        """crawl() must raise ValueError when base_url has no scheme."""
        with pytest.raises(ValueError, match="scheme"):
            crawl("example.com")

    @patch("core.crawler.time.sleep", return_value=None)
    @patch("core.crawler._build_session")
    def test_result_urls_are_sorted(self, mock_build_session, mock_sleep):
        """result.urls must be lexicographically sorted."""
        session = MagicMock()
        mock_build_session.return_value = session
        pages = {
            BASE_URL: '<a href="/z">Z</a><a href="/a">A</a>',
            "https://example.com/z": EMPTY_HTML,
            "https://example.com/a": EMPTY_HTML,
        }
        session.get.side_effect = self._session_get_side_effect(pages)

        result = crawl(BASE_URL, max_depth=1, respect_robots=False, rate_limit=0)

        assert result.urls == sorted(result.urls)

    @patch("core.crawler.time.sleep", return_value=None)
    @patch("core.crawler._build_session")
    def test_rate_limit_called_per_request(self, mock_build_session, mock_sleep):
        """time.sleep must be called once per successfully fetched page."""
        session = MagicMock()
        mock_build_session.return_value = session
        pages = {
            BASE_URL: HOME_HTML,
            "https://example.com/about": EMPTY_HTML,
            "https://example.com/contact": EMPTY_HTML,
        }
        session.get.side_effect = self._session_get_side_effect(pages)

        crawl(BASE_URL, max_depth=1, respect_robots=False, rate_limit=0.5)

        # sleep must have been called at least once per visited page
        assert mock_sleep.call_count >= 3
