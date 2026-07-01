"""
WebGuard Scanner - Web Crawler Module
======================================
This module provides a web crawler (spider) that systematically browses a
target website, discovers all internal URLs and HTML forms, and returns
structured results consumed by the scanner modules.

Key behaviors:
    - Respects ``robots.txt`` via :mod:`urllib.robotparser`.
    - Stays strictly within the base domain (no cross-domain following).
    - Applies a configurable rate-limit delay between requests.
    - Uses a descriptive ``User-Agent`` header.
    - Gracefully handles HTTP timeouts and connection errors.
    - Emits structured log messages at every decision point.

Typical usage::

    from core.crawler import crawl

    result = crawl("https://example.com", max_depth=2)
    print(result.urls)   # ['https://example.com/about', ...]
    print(result.forms)  # [{'action': '/login', 'method': 'post', 'inputs': [...]}]
"""

from __future__ import annotations

import logging
import time
from collections import deque
from dataclasses import dataclass, field
from typing import Deque, Dict, List, Optional, Set, Tuple
from urllib.parse import urljoin, urlparse
from urllib.robotparser import RobotFileParser

import requests
from bs4 import BeautifulSoup

# ── Module Logger ─────────────────────────────────────────────────────────────
logger = logging.getLogger(__name__)

# ── Constants ─────────────────────────────────────────────────────────────────
USER_AGENT: str = "WebGuard-Scanner/1.0 (+https://github.com/webguard-scanner)"
RATE_LIMIT_SECONDS: float = 0.5
DEFAULT_TIMEOUT: int = 10
DEFAULT_MAX_DEPTH: int = 2


# ── Data Structures ───────────────────────────────────────────────────────────


@dataclass
class FormInput:
    """Represents a single ``<input>``, ``<textarea>``, or ``<select>`` field.

    Attributes:
        name: The ``name`` attribute of the field, or ``None`` if absent.
        input_type: The ``type`` attribute (e.g. ``"text"``, ``"hidden"``).
        value: The default ``value`` attribute, or ``None`` if absent.
    """

    name: Optional[str]
    input_type: str
    value: Optional[str]


@dataclass
class FormInfo:
    """Represents a discovered HTML ``<form>`` element.

    Attributes:
        page_url: The URL of the page where the form was found.
        action: The resolved absolute URL the form submits to.
        method: The HTTP method (``"get"`` or ``"post"``).
        inputs: All input fields belonging to this form.
    """

    page_url: str
    action: str
    method: str
    inputs: List[FormInput] = field(default_factory=list)


@dataclass
class CrawlResult:
    """Aggregated results from a completed crawl session.

    Attributes:
        urls: All internal URLs successfully visited (deduplicated, sorted).
        forms: All :class:`FormInfo` objects discovered across all pages.
        errors: Mapping of URL → error message for failed requests.
    """

    urls: List[str] = field(default_factory=list)
    forms: List[FormInfo] = field(default_factory=list)
    errors: Dict[str, str] = field(default_factory=dict)


# ── Public API ────────────────────────────────────────────────────────────────


def crawl(
    base_url: str,
    max_depth: int = DEFAULT_MAX_DEPTH,
    respect_robots: bool = True,
    rate_limit: float = RATE_LIMIT_SECONDS,
    timeout: int = DEFAULT_TIMEOUT,
) -> CrawlResult:
    """Crawl a website starting from *base_url* and return discovered content.

    The crawler performs a breadth-first traversal up to *max_depth* levels
    deep. Only URLs within the same scheme + netloc as *base_url* are followed.
    External links are silently discarded.

    Args:
        base_url: The starting URL (e.g. ``"https://example.com"``).
            Must include the scheme (``http://`` or ``https://``).
        max_depth: Maximum link depth to crawl from *base_url*.
            Depth ``0`` visits only the base URL itself. Defaults to ``2``.
        respect_robots: When ``True`` the crawler fetches and honours the
            target's ``robots.txt`` before requesting each URL. Defaults to
            ``True``.
        rate_limit: Seconds to sleep between consecutive HTTP requests.
            Prevents overloading the target server. Defaults to ``0.5``.
        timeout: Per-request connection+read timeout in seconds. Defaults
            to ``10``.

    Returns:
        :class:`CrawlResult` containing:
            - ``urls``  – sorted list of all internal URLs visited.
            - ``forms`` – all HTML forms found, with inputs and resolved actions.
            - ``errors``– mapping of URL → error description for failures.

    Example::

        result = crawl("https://example.com", max_depth=2)
        for form in result.forms:
            print(form.action, form.method, [i.name for i in form.inputs])
    """
    parsed_base = urlparse(base_url)
    if not parsed_base.scheme or not parsed_base.netloc:
        raise ValueError(
            f"base_url must include a scheme and host, got: {base_url!r}"
        )

    base_origin: str = f"{parsed_base.scheme}://{parsed_base.netloc}"
    logger.info("Starting crawl | base=%s | max_depth=%d", base_url, max_depth)

    session = _build_session()
    robot_parser = _load_robots(base_origin, session, timeout) if respect_robots else None

    result = CrawlResult()
    visited: Set[str] = set()

    # Queue items: (url, current_depth)
    queue: Deque[Tuple[str, int]] = deque()
    queue.append((base_url, 0))

    while queue:
        url, depth = queue.popleft()
        url = _normalize_url(url)

        if url in visited:
            logger.debug("Skip (already visited): %s", url)
            continue

        if not _is_internal(url, base_origin):
            logger.debug("Skip (external): %s", url)
            continue

        if robot_parser and not robot_parser.can_fetch(USER_AGENT, url):
            logger.warning("Blocked by robots.txt: %s", url)
            continue

        visited.add(url)
        logger.info("Crawling [depth=%d]: %s", depth, url)

        # ── Fetch page ────────────────────────────────────────────────────────
        html = _fetch(url, session, timeout, result)
        if html is None:
            continue  # error already recorded by _fetch

        result.urls.append(url)

        # ── Parse content ─────────────────────────────────────────────────────
        soup = BeautifulSoup(html, "html.parser")
        _extract_forms(soup, url, result)

        if depth < max_depth:
            for link in _extract_links(soup, url, base_origin):
                if link not in visited:
                    queue.append((link, depth + 1))

        # ── Rate limit ────────────────────────────────────────────────────────
        time.sleep(rate_limit)

    result.urls.sort()
    logger.info(
        "Crawl complete | urls=%d | forms=%d | errors=%d",
        len(result.urls),
        len(result.forms),
        len(result.errors),
    )
    return result


# ── Private Helpers ───────────────────────────────────────────────────────────


def _build_session() -> requests.Session:
    """Create a :class:`requests.Session` with the scanner's User-Agent.

    Returns:
        Configured :class:`requests.Session`.
    """
    session = requests.Session()
    session.headers.update(
        {
            "User-Agent": USER_AGENT,
            "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
            "Accept-Language": "en-US,en;q=0.5",
        }
    )
    return session


def _load_robots(
    base_origin: str,
    session: requests.Session,
    timeout: int,
) -> RobotFileParser:
    """Fetch and parse the ``robots.txt`` file for *base_origin*.

    If the ``robots.txt`` cannot be fetched (network error, 404, etc.),
    an **empty** parser is returned, which allows all URLs by default.

    Args:
        base_origin: Scheme + host of the target (e.g. ``"https://example.com"``).
        session: Active :class:`requests.Session` to reuse for the request.
        timeout: Request timeout in seconds.

    Returns:
        A populated :class:`~urllib.robotparser.RobotFileParser` instance.
    """
    robots_url = f"{base_origin}/robots.txt"
    parser = RobotFileParser()
    parser.set_url(robots_url)

    try:
        response = session.get(robots_url, timeout=timeout)
        if response.ok:
            parser.parse(response.text.splitlines())
            logger.debug("robots.txt loaded from %s", robots_url)
        else:
            logger.debug("robots.txt not found (%d), allowing all.", response.status_code)
    except requests.RequestException as exc:
        logger.warning("Could not fetch robots.txt from %s: %s", robots_url, exc)

    return parser


def _fetch(
    url: str,
    session: requests.Session,
    timeout: int,
    result: CrawlResult,
) -> Optional[str]:
    """Fetch *url* and return the response HTML body.

    Records any network or HTTP error in *result.errors* and returns ``None``
    so the caller can safely skip processing.

    Args:
        url: Absolute URL to fetch.
        session: Active :class:`requests.Session`.
        timeout: Request timeout in seconds.
        result: :class:`CrawlResult` to write error entries into.

    Returns:
        The decoded HTML string on success, or ``None`` on any failure.
    """
    try:
        response = session.get(url, timeout=timeout, allow_redirects=True)
        content_type = response.headers.get("Content-Type", "")

        if response.status_code >= 400:
            msg = f"HTTP {response.status_code}"
            logger.warning("HTTP error for %s: %s", url, msg)
            result.errors[url] = msg
            return None

        if "text/html" not in content_type:
            logger.debug("Skip non-HTML (%s): %s", content_type, url)
            return None

        return response.text

    except requests.Timeout:
        msg = "Request timed out"
        logger.warning("Timeout for %s", url)
        result.errors[url] = msg
        return None

    except requests.ConnectionError as exc:
        msg = f"Connection error: {exc}"
        logger.warning("Connection error for %s: %s", url, exc)
        result.errors[url] = msg
        return None

    except requests.RequestException as exc:
        msg = f"Request failed: {exc}"
        logger.error("Unexpected error for %s: %s", url, exc)
        result.errors[url] = msg
        return None


def _extract_links(
    soup: BeautifulSoup,
    page_url: str,
    base_origin: str,
) -> List[str]:
    """Parse all ``<a href>`` links from *soup* and return internal ones.

    Args:
        soup: Parsed :class:`~bs4.BeautifulSoup` document.
        page_url: Absolute URL of the current page (used for relative resolution).
        base_origin: Scheme + host of the target domain.

    Returns:
        List of normalized absolute URLs that belong to *base_origin*.
    """
    links: List[str] = []
    for tag in soup.find_all("a", href=True):
        raw_href: str = tag["href"].strip()

        # Skip non-navigable hrefs
        if raw_href.startswith(("javascript:", "mailto:", "tel:", "#")):
            continue

        absolute = urljoin(page_url, raw_href)
        absolute = _normalize_url(absolute)

        if _is_internal(absolute, base_origin):
            links.append(absolute)
        else:
            logger.debug("External link ignored: %s", absolute)

    return links


def _extract_forms(
    soup: BeautifulSoup,
    page_url: str,
    result: CrawlResult,
) -> None:
    """Extract all ``<form>`` elements from *soup* and append to *result*.

    Each form is converted into a :class:`FormInfo` with a resolved action
    URL and a list of :class:`FormInput` objects for every ``<input>``,
    ``<textarea>``, and ``<select>`` element found inside it.

    Args:
        soup: Parsed :class:`~bs4.BeautifulSoup` document.
        page_url: Absolute URL of the page containing the forms.
        result: :class:`CrawlResult` to append :class:`FormInfo` entries into.
    """
    for form_tag in soup.find_all("form"):
        raw_action: str = form_tag.get("action", "") or ""
        action_url: str = _normalize_url(urljoin(page_url, raw_action.strip()))
        method: str = (form_tag.get("method") or "get").lower()

        inputs: List[FormInput] = []

        # <input> elements
        for inp in form_tag.find_all("input"):
            inputs.append(
                FormInput(
                    name=inp.get("name"),
                    input_type=(inp.get("type") or "text").lower(),
                    value=inp.get("value"),
                )
            )

        # <textarea> elements
        for textarea in form_tag.find_all("textarea"):
            inputs.append(
                FormInput(
                    name=textarea.get("name"),
                    input_type="textarea",
                    value=textarea.string,
                )
            )

        # <select> elements
        for select in form_tag.find_all("select"):
            inputs.append(
                FormInput(
                    name=select.get("name"),
                    input_type="select",
                    value=None,
                )
            )

        form_info = FormInfo(
            page_url=page_url,
            action=action_url,
            method=method,
            inputs=inputs,
        )
        result.forms.append(form_info)
        logger.debug(
            "Form found | page=%s | action=%s | method=%s | inputs=%d",
            page_url,
            action_url,
            method,
            len(inputs),
        )


def _is_internal(url: str, base_origin: str) -> bool:
    """Return ``True`` if *url* belongs to the same origin as *base_origin*.

    Args:
        url: Absolute URL to test.
        base_origin: ``scheme://host`` string of the target domain.

    Returns:
        ``True`` if scheme and netloc of *url* match *base_origin*.
    """
    parsed = urlparse(url)
    origin = f"{parsed.scheme}://{parsed.netloc}"
    return origin == base_origin


def _normalize_url(url: str) -> str:
    """Strip fragment identifiers and trailing slashes for consistent dedup.

    Args:
        url: Raw URL string.

    Returns:
        Normalized URL string without fragment.
    """
    parsed = urlparse(url)
    # Drop fragment; keep everything else intact
    normalized = parsed._replace(fragment="").geturl()
    return normalized
