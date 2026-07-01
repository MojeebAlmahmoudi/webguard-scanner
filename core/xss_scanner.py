"""
WebGuard Scanner - XSS Scanner Module
=======================================
This module detects **Reflected Cross-Site Scripting (XSS)** vulnerabilities
by injecting educational test payloads into every injectable field of an HTML
form and analysing whether those payloads are echoed back in the server's
response without proper sanitisation.

.. warning::
    The payloads used here are **educational / non-destructive**. They are
    designed to demonstrate reflection behaviour, not to execute malicious
    code in a victim's browser. Use this tool only on systems you are
    authorised to test.

Detection Classification
------------------------
Each tested field is classified into one of three verdict levels:

``Vulnerable``
    The exact payload is reflected in the response body **unencoded** — it
    appears in a context where a browser would execute it (inside a
    ``<script>`` block, an event attribute, or as a raw tag).

``Possibly Vulnerable``
    The payload's **unique marker** is reflected but critical characters are
    HTML-entity-encoded (e.g. ``<`` → ``&lt;``). The server receives the
    input but partial encoding may still be bypassable.

``Not Vulnerable``
    No trace of the payload or its marker is found in the response. The
    application correctly rejects or silently drops the input.

Public API::

    from core.xss_scanner import scan_xss, XSSFinding
    from core.crawler import FormInfo, FormInput

    form = FormInfo(
        page_url="https://example.com/search",
        action="https://example.com/search",
        method="get",
        inputs=[FormInput(name="q", input_type="text", value=None)],
    )
    findings = scan_xss(form, base_url="https://example.com")
    for f in findings:
        print(f.field_name, f.verdict, f.severity)
"""

from __future__ import annotations

import logging
import re
from dataclasses import dataclass, field
from typing import Dict, List, Optional, Tuple
from urllib.parse import urljoin

import requests
from bs4 import BeautifulSoup

from core.crawler import FormInfo, FormInput

# ── Module logger ─────────────────────────────────────────────────────────────
logger = logging.getLogger(__name__)

# ── Constants ─────────────────────────────────────────────────────────────────
USER_AGENT: str = "WebGuard-Scanner/1.0 (+https://github.com/webguard-scanner)"
DEFAULT_TIMEOUT: int = 10

# ── Verdict labels ────────────────────────────────────────────────────────────
VERDICT_VULNERABLE = "Vulnerable"
VERDICT_POSSIBLY   = "Possibly Vulnerable"
VERDICT_SAFE       = "Not Vulnerable"

# ── Severity mapping per verdict ──────────────────────────────────────────────
_VERDICT_SEVERITY: Dict[str, str] = {
    VERDICT_VULNERABLE: "high",
    VERDICT_POSSIBLY:   "medium",
    VERDICT_SAFE:       "info",
}

# ── Input types that accept free-text (injectable) ────────────────────────────
_INJECTABLE_TYPES: frozenset[str] = frozenset(
    {"text", "search", "email", "url", "tel", "textarea", "hidden", "number", "password"}
)

# ── Educational XSS payloads ──────────────────────────────────────────────────
# Each payload is paired with a *unique marker* string that is unlikely to
# appear in a normal response. The marker is used for partial-reflection
# detection even when critical characters are encoded.
#
# Format: (payload_string, unique_marker)
_PAYLOADS: List[Tuple[str, str]] = [
    # Basic script injection
    (
        '<script>/*WGXSS1*/alert(1)</script>',
        "WGXSS1",
    ),
    # Image onerror event
    (
        '<img src=x onerror=/*WGXSS2*/alert(1)>',
        "WGXSS2",
    ),
    # SVG onload event
    (
        '<svg onload=/*WGXSS3*/alert(1)>',
        "WGXSS3",
    ),
    # Attribute break-out with event handler
    (
        '"><svg onload=/*WGXSS4*/alert(1)>',
        "WGXSS4",
    ),
    # JavaScript URI
    (
        "javascript:/*WGXSS5*/alert(1)",
        "WGXSS5",
    ),
]

# ── Patterns that indicate the payload was parsed as HTML (not just text) ─────
# These compiled regexes match common XSS execution contexts in the raw HTML.
_EXECUTION_CONTEXT_PATTERNS: List[re.Pattern[str]] = [
    re.compile(r"<script[^>]*>.*?WGXSS", re.IGNORECASE | re.DOTALL),
    re.compile(r"on\w+\s*=\s*['\"]?[^'\"]*WGXSS", re.IGNORECASE),
    re.compile(r"<svg[^>]*WGXSS", re.IGNORECASE),
    re.compile(r"<img[^>]*WGXSS", re.IGNORECASE),
    re.compile(r"javascript:[^'\"]*WGXSS", re.IGNORECASE),
]


# ── Data model ────────────────────────────────────────────────────────────────


@dataclass
class XSSFinding:
    """Result of a reflected XSS test on a single form field.

    Attributes:
        field_name: Name attribute of the tested input field, or
            ``"<unnamed>"`` if the field has no ``name`` attribute.
        payload_used: The exact payload string that was submitted.
        verdict: Classification result — one of ``"Vulnerable"``,
            ``"Possibly Vulnerable"``, or ``"Not Vulnerable"``.
        severity: Risk level derived from *verdict*:
            ``"high"`` / ``"medium"`` / ``"info"``.
        evidence: Short description of what was observed in the response
            (reflected raw text, encoded characters, or nothing).
        form_action: The URL the form was submitted to.
        form_method: HTTP method used (``"get"`` or ``"post"``).
    """

    field_name: str
    payload_used: str
    verdict: str
    severity: str
    evidence: str
    form_action: str = ""
    form_method: str = "get"


# ── Public API ────────────────────────────────────────────────────────────────


def scan_xss(
    form: FormInfo,
    base_url: str,
    timeout: int = DEFAULT_TIMEOUT,
) -> List[XSSFinding]:
    """Test a single HTML form for Reflected XSS vulnerabilities.

    For every injectable input field in *form*, the function submits each
    payload in :data:`_PAYLOADS` and analyses the HTTP response for
    reflection. The first payload that produces the most severe verdict for
    a given field is recorded; remaining payloads are skipped for that field
    (fail-fast per field).

    Args:
        form: A :class:`~core.crawler.FormInfo` object describing the form
            to test. Typically obtained from :func:`~core.crawler.crawl`.
        base_url: The base URL of the target website. Used to resolve
            relative ``action`` URLs when *form.action* is relative.
        timeout: Per-request HTTP timeout in seconds. Defaults to ``10``.

    Returns:
        A :class:`list` of :class:`XSSFinding` objects — one entry per
        (field, payload) combination that produced a non-safe verdict, plus
        one ``"Not Vulnerable"`` entry per field where no payload reflected.
        Fields with no ``name`` attribute or non-injectable types are skipped.

    Example::

        findings = scan_xss(form, base_url="https://example.com")
        vulnerable = [f for f in findings if f.verdict == "Vulnerable"]
    """
    action_url = _resolve_action(form.action, base_url)
    injectable = _get_injectable_inputs(form)

    if not injectable:
        logger.info(
            "No injectable fields in form | action=%s | inputs=%d",
            action_url, len(form.inputs),
        )
        return []

    logger.info(
        "XSS scan started | action=%s | method=%s | injectable_fields=%d",
        action_url, form.method, len(injectable),
    )

    session = _build_session()
    findings: List[XSSFinding] = []

    for inp in injectable:
        field_name = inp.name or "<unnamed>"
        logger.debug("Testing field: %s", field_name)

        field_finding = _test_field(
            field_name=field_name,
            form=form,
            action_url=action_url,
            injectable_inputs=injectable,
            session=session,
            timeout=timeout,
        )
        findings.append(field_finding)

        logger.info(
            "Field result | field=%s | verdict=%s | severity=%s",
            field_name, field_finding.verdict, field_finding.severity,
        )

    vulnerable_count = sum(1 for f in findings if f.verdict == VERDICT_VULNERABLE)
    possibly_count   = sum(1 for f in findings if f.verdict == VERDICT_POSSIBLY)
    logger.info(
        "XSS scan complete | action=%s | vulnerable=%d | possibly=%d | safe=%d",
        action_url, vulnerable_count, possibly_count,
        len(findings) - vulnerable_count - possibly_count,
    )
    return findings


# ── Private helpers ───────────────────────────────────────────────────────────


def _resolve_action(action: str, base_url: str) -> str:
    """Return an absolute URL for the form's action attribute.

    Args:
        action: Raw ``action`` value from the form (may be relative).
        base_url: Base URL of the website for relative resolution.

    Returns:
        Absolute URL string.
    """
    if action.startswith(("http://", "https://")):
        return action
    return urljoin(base_url, action)


def _get_injectable_inputs(form: FormInfo) -> List[FormInput]:
    """Return only the injectable (text-type) inputs from *form*.

    Filters out submit buttons, checkboxes, radio buttons, file inputs,
    select menus, and any field without a ``name`` attribute.

    Args:
        form: The :class:`~core.crawler.FormInfo` to filter.

    Returns:
        List of :class:`~core.crawler.FormInput` objects suitable for
        payload injection.
    """
    injectable = [
        inp for inp in form.inputs
        if inp.name  # must have a name to be submitted
        and inp.input_type in _INJECTABLE_TYPES
    ]
    logger.debug(
        "Injectable inputs: %s",
        [i.name for i in injectable],
    )
    return injectable


def _build_session() -> requests.Session:
    """Create a :class:`requests.Session` with the scanner's ``User-Agent``.

    Returns:
        Configured :class:`requests.Session` instance.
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


def _build_form_data(
    injectable_inputs: List[FormInput],
    target_field: str,
    payload: str,
) -> Dict[str, str]:
    """Build the form data dictionary for a single injection attempt.

    All injectable fields are populated with a benign placeholder value
    (``"webguard_test"``) **except** the *target_field*, which receives
    the *payload*.

    Args:
        injectable_inputs: All injectable fields in the form.
        target_field: The ``name`` of the field to inject the payload into.
        payload: The XSS payload string.

    Returns:
        Dict mapping field name → value, ready for ``requests`` submission.
    """
    data: Dict[str, str] = {}
    for inp in injectable_inputs:
        if inp.name == target_field:
            data[inp.name] = payload
        else:
            data[inp.name] = inp.value or "webguard_test"
    return data


def _submit_form(
    action_url: str,
    method: str,
    data: Dict[str, str],
    session: requests.Session,
    timeout: int,
) -> Optional[str]:
    """Submit a form and return the response body HTML.

    Args:
        action_url: Absolute URL to submit the form to.
        method: HTTP method — ``"get"`` or ``"post"``.
        data: Form field data dict.
        session: Active :class:`requests.Session`.
        timeout: Request timeout in seconds.

    Returns:
        Response HTML as a string, or ``None`` on any error.
    """
    try:
        if method == "post":
            response = session.post(action_url, data=data, timeout=timeout, allow_redirects=True)
        else:
            response = session.get(action_url, params=data, timeout=timeout, allow_redirects=True)

        if response.status_code >= 400:
            logger.warning(
                "Form submission returned HTTP %d | url=%s",
                response.status_code, action_url,
            )
            return None

        return response.text

    except requests.Timeout:
        logger.warning("Timeout submitting form to %s", action_url)
        return None
    except requests.ConnectionError as exc:
        logger.warning("Connection error submitting form to %s: %s", action_url, exc)
        return None
    except requests.RequestException as exc:
        logger.error("Unexpected error submitting form to %s: %s", action_url, exc)
        return None


def _analyse_response(html: str, payload: str, marker: str) -> Tuple[str, str]:
    """Determine the XSS verdict by analysing the server's response HTML.

    Analysis is performed in three stages:

    1. **Execution context check** — search for the marker inside tags or
       attributes where a browser would execute JavaScript. If found →
       ``Vulnerable``.
    2. **Raw reflection check** — look for the unencoded payload string in
       the raw HTML source. If found → ``Vulnerable``.
    3. **Encoded reflection check** — look for the marker string in the
       BeautifulSoup text representation (entity-decoded). If found but the
       raw check failed → ``Possibly Vulnerable``.
    4. **No reflection** → ``Not Vulnerable``.

    Args:
        html: The full HTML response body as a string.
        payload: The exact payload string that was submitted.
        marker: The unique marker embedded in the payload (e.g. ``"WGXSS1"``).

    Returns:
        A tuple of ``(verdict, evidence)`` where *verdict* is one of the
        :data:`VERDICT_*` constants and *evidence* is a human-readable
        description of the observation.
    """
    # Stage 1 — execution context (most severe)
    for pattern in _EXECUTION_CONTEXT_PATTERNS:
        if pattern.search(html):
            return (
                VERDICT_VULNERABLE,
                f"Payload reflected in executable HTML context matching pattern: "
                f"{pattern.pattern!r}",
            )

    # Stage 2 — raw (unencoded) reflection in source
    if payload in html:
        return (
            VERDICT_VULNERABLE,
            f"Payload reflected verbatim in raw HTML source.",
        )

    # Stage 3 — encoded/partial reflection
    # BeautifulSoup decodes HTML entities, so if the marker appears in
    # decoded text but not in raw HTML, the server encoded the dangerous chars.
    soup = BeautifulSoup(html, "html.parser")
    decoded_text = soup.get_text(separator=" ")
    if marker in decoded_text or marker in html:
        return (
            VERDICT_POSSIBLY,
            f"Marker '{marker}' found in response (possibly HTML-encoded). "
            f"Critical characters may be sanitised but reflection exists.",
        )

    return (
        VERDICT_SAFE,
        "No trace of the payload or its marker found in the response.",
    )


def _test_field(
    field_name: str,
    form: FormInfo,
    action_url: str,
    injectable_inputs: List[FormInput],
    session: requests.Session,
    timeout: int,
) -> XSSFinding:
    """Test a single form field against all payloads, return the worst finding.

    Iterates over :data:`_PAYLOADS` in order. Stops early when
    ``Vulnerable`` is confirmed (fail-fast). Returns the most severe
    :class:`XSSFinding` observed, or a ``Not Vulnerable`` finding if all
    payloads were benign.

    Args:
        field_name: The ``name`` attribute of the field under test.
        form: The parent :class:`~core.crawler.FormInfo`.
        action_url: Resolved absolute form action URL.
        injectable_inputs: All injectable fields in the form.
        session: Active :class:`requests.Session`.
        timeout: Request timeout in seconds.

    Returns:
        The most severe :class:`XSSFinding` observed for this field.
    """
    best_finding: Optional[XSSFinding] = None

    for payload, marker in _PAYLOADS:
        data = _build_form_data(injectable_inputs, field_name, payload)
        html = _submit_form(action_url, form.method, data, session, timeout)

        if html is None:
            logger.debug(
                "No response for payload | field=%s | payload=%r",
                field_name, payload[:40],
            )
            continue

        verdict, evidence = _analyse_response(html, payload, marker)

        finding = XSSFinding(
            field_name=field_name,
            payload_used=payload,
            verdict=verdict,
            severity=_VERDICT_SEVERITY[verdict],
            evidence=evidence,
            form_action=action_url,
            form_method=form.method,
        )

        logger.debug(
            "Payload result | field=%s | verdict=%s | payload=%r",
            field_name, verdict, payload[:40],
        )

        # Upgrade to this finding if it is more severe than the current best
        if best_finding is None or _severity_rank(verdict) > _severity_rank(best_finding.verdict):
            best_finding = finding

        # Stop early on confirmed vulnerability
        if verdict == VERDICT_VULNERABLE:
            break

    # If no response was received for any payload, return a safe finding
    if best_finding is None:
        best_finding = XSSFinding(
            field_name=field_name,
            payload_used="",
            verdict=VERDICT_SAFE,
            severity=_VERDICT_SEVERITY[VERDICT_SAFE],
            evidence="All requests failed — could not evaluate field.",
            form_action=action_url,
            form_method=form.method,
        )

    return best_finding


def _severity_rank(verdict: str) -> int:
    """Map a verdict string to a numeric rank for comparison.

    Args:
        verdict: One of the :data:`VERDICT_*` constants.

    Returns:
        Integer rank: ``2`` = Vulnerable, ``1`` = Possibly Vulnerable, ``0`` = Not Vulnerable.
    """
    return {
        VERDICT_VULNERABLE: 2,
        VERDICT_POSSIBLY:   1,
        VERDICT_SAFE:       0,
    }.get(verdict, 0)
