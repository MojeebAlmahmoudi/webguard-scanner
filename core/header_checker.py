"""
WebGuard Scanner - HTTP Security Headers Checker Module
========================================================
This module audits the HTTP response headers of a target web application
and evaluates their security posture against OWASP and Mozilla Observatory
best practices.

Each header is evaluated against a known-good policy. Missing or
misconfigured headers are flagged with a severity level and a concrete
remediation recommendation.

Headers Audited:
    ┌──────────────────────────────────┬──────────┐
    │ Header                           │ Severity │
    ├──────────────────────────────────┼──────────┤
    │ Content-Security-Policy          │ high     │
    │ Strict-Transport-Security (HSTS) │ high     │
    │ X-Frame-Options                  │ medium   │
    │ X-Content-Type-Options           │ medium   │
    │ Referrer-Policy                  │ low      │
    │ Permissions-Policy               │ low      │
    └──────────────────────────────────┴──────────┘

Public API::

    from core.header_checker import check_headers, HeaderFinding

    findings = check_headers("https://example.com")
    for f in findings:
        print(f.header_name, f.exists, f.severity, f.recommendation)
"""

from __future__ import annotations

import logging
from dataclasses import dataclass, field
from typing import Callable, Dict, List, Optional

import requests

# ── Module logger ─────────────────────────────────────────────────────────────
logger = logging.getLogger(__name__)

# ── Constants ─────────────────────────────────────────────────────────────────
USER_AGENT: str = "WebGuard-Scanner/1.0 (+https://github.com/webguard-scanner)"
DEFAULT_TIMEOUT: int = 10


# ── Severity levels (for documentation clarity) ───────────────────────────────
class Severity:
    """Enumerated severity constants."""

    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFO = "info"


# ── Data model ────────────────────────────────────────────────────────────────


@dataclass
class HeaderFinding:
    """Result of auditing a single HTTP security header.

    Attributes:
        header_name: The canonical HTTP header name (e.g. ``"Content-Security-Policy"``).
        exists: ``True`` if the header is present in the response, ``False`` if missing.
        current_value: The raw header value as returned by the server, or ``None``
            if the header is absent.
        severity: Risk level when the header is missing or misconfigured.
            One of ``"high"`` | ``"medium"`` | ``"low"`` | ``"info"``.
        recommendation: Actionable guidance explaining the expected value or
            configuration to remediate the finding.
        status: Human-readable audit status: ``"present"`` | ``"missing"`` | ``"weak"``.
    """

    header_name: str
    exists: bool
    severity: str
    recommendation: str
    current_value: Optional[str] = None
    status: str = "missing"


# ── Header policy registry ────────────────────────────────────────────────────


@dataclass
class _HeaderPolicy:
    """Internal descriptor for a single header's audit rule.

    Attributes:
        name: Canonical header name (case-insensitive matching is applied when
            reading the response).
        severity: Severity to assign when the header is missing.
        recommendation: Remediation text shown in the finding.
        validator: Optional callable ``(value: str) -> str | None`` that receives
            the header's current value and returns a ``"weak"`` reason string if
            the value is considered insufficient, or ``None`` if it is acceptable.
    """

    name: str
    severity: str
    recommendation: str
    validator: Optional[Callable[[str], Optional[str]]] = None


def _validate_hsts(value: str) -> Optional[str]:
    """Return a weakness description if HSTS *value* is insufficient.

    Args:
        value: Raw ``Strict-Transport-Security`` header value.

    Returns:
        A short weakness message, or ``None`` if the value is acceptable.
    """
    value_lower = value.lower()

    if "max-age" not in value_lower:
        return "max-age directive is missing"

    # Extract max-age seconds
    for part in value_lower.replace(";", " ").split():
        if part.startswith("max-age="):
            try:
                seconds = int(part.split("=", 1)[1])
                if seconds < 31_536_000:  # less than 1 year
                    return f"max-age={seconds} is below the recommended minimum of 31536000 (1 year)"
            except ValueError:
                return "max-age value is not a valid integer"

    return None


def _validate_csp(value: str) -> Optional[str]:
    """Return a weakness description for common CSP pitfalls.

    Args:
        value: Raw ``Content-Security-Policy`` header value.

    Returns:
        A short weakness message, or ``None`` if no obvious issue is found.
    """
    value_lower = value.lower()
    if "unsafe-inline" in value_lower:
        return "'unsafe-inline' weakens CSP by allowing inline scripts/styles"
    if "unsafe-eval" in value_lower:
        return "'unsafe-eval' weakens CSP by allowing eval() and related functions"
    if value_lower.strip() == "":
        return "CSP value is empty"
    return None


def _validate_x_frame_options(value: str) -> Optional[str]:
    """Validate X-Frame-Options against allowed values.

    Args:
        value: Raw ``X-Frame-Options`` header value.

    Returns:
        A short weakness message, or ``None`` if the value is valid.
    """
    allowed = {"deny", "sameorigin"}
    if value.strip().lower() not in allowed:
        return f"'{value}' is not a recognised value; use 'DENY' or 'SAMEORIGIN'"
    return None


def _validate_referrer_policy(value: str) -> Optional[str]:
    """Validate Referrer-Policy against safe values.

    Args:
        value: Raw ``Referrer-Policy`` header value.

    Returns:
        A short weakness message, or ``None`` if the value is acceptable.
    """
    unsafe = {"unsafe-url", "no-referrer-when-downgrade"}
    if value.strip().lower() in unsafe:
        return (
            f"'{value}' leaks full URLs to third parties; prefer "
            "'strict-origin-when-cross-origin' or 'no-referrer'"
        )
    return None


# Registry of all headers to audit, in display order.
_HEADER_POLICIES: List[_HeaderPolicy] = [
    _HeaderPolicy(
        name="Content-Security-Policy",
        severity=Severity.HIGH,
        recommendation=(
            "Add a Content-Security-Policy header to restrict resource loading. "
            "Example: \"default-src 'self'; script-src 'self'; object-src 'none';\""
        ),
        validator=_validate_csp,
    ),
    _HeaderPolicy(
        name="Strict-Transport-Security",
        severity=Severity.HIGH,
        recommendation=(
            "Add Strict-Transport-Security to enforce HTTPS. "
            "Recommended: \"max-age=31536000; includeSubDomains; preload\""
        ),
        validator=_validate_hsts,
    ),
    _HeaderPolicy(
        name="X-Frame-Options",
        severity=Severity.MEDIUM,
        recommendation=(
            "Add X-Frame-Options to prevent clickjacking attacks. "
            "Recommended value: \"DENY\" or \"SAMEORIGIN\""
        ),
        validator=_validate_x_frame_options,
    ),
    _HeaderPolicy(
        name="X-Content-Type-Options",
        severity=Severity.MEDIUM,
        recommendation=(
            "Add X-Content-Type-Options: nosniff to prevent MIME-type sniffing attacks."
        ),
    ),
    _HeaderPolicy(
        name="Referrer-Policy",
        severity=Severity.LOW,
        recommendation=(
            "Add Referrer-Policy to control what referrer information is sent. "
            "Recommended: \"strict-origin-when-cross-origin\""
        ),
        validator=_validate_referrer_policy,
    ),
    _HeaderPolicy(
        name="Permissions-Policy",
        severity=Severity.LOW,
        recommendation=(
            "Add Permissions-Policy to restrict browser features. "
            "Example: \"camera=(), microphone=(), geolocation=()\""
        ),
    ),
]


# ── Public API ────────────────────────────────────────────────────────────────


def check_headers(
    url: str,
    timeout: int = DEFAULT_TIMEOUT,
) -> List[HeaderFinding]:
    """Fetch *url* and audit its HTTP security response headers.

    Sends a HEAD request (falls back to GET on failure) to *url*, then
    evaluates each header in :data:`_HEADER_POLICIES` against the response.

    A :class:`HeaderFinding` is produced for **every** audited header
    regardless of whether it is present or absent, making the output
    suitable for both reporting and CI enforcement.

    Args:
        url: Absolute URL to inspect (e.g. ``"https://example.com"``).
        timeout: Per-request connection+read timeout in seconds. Defaults to
            ``10``.

    Returns:
        A :class:`list` of :class:`HeaderFinding` objects — one per audited
        header — ordered as defined in :data:`_HEADER_POLICIES`.

    Raises:
        Does **not** raise. Network and HTTP errors are logged and result in
        an empty list being returned.

    Example::

        findings = check_headers("https://example.com")
        missing = [f for f in findings if not f.exists]
        for f in missing:
            print(f"MISSING [{f.severity.upper()}] {f.header_name}")
    """
    logger.info("Checking security headers | url=%s", url)

    response_headers = _fetch_headers(url, timeout)
    if response_headers is None:
        logger.error("Header check aborted — could not reach %s", url)
        return []

    # Normalise keys to lowercase for case-insensitive lookup
    normalised: Dict[str, str] = {k.lower(): v for k, v in response_headers.items()}

    findings: List[HeaderFinding] = []
    for policy in _HEADER_POLICIES:
        finding = _evaluate_policy(policy, normalised)
        findings.append(finding)
        _log_finding(finding)

    logger.info(
        "Header audit complete | url=%s | total=%d | missing=%d | weak=%d",
        url,
        len(findings),
        sum(1 for f in findings if f.status == "missing"),
        sum(1 for f in findings if f.status == "weak"),
    )
    return findings


# ── Private helpers ───────────────────────────────────────────────────────────


def _fetch_headers(url: str, timeout: int) -> Optional[Dict[str, str]]:
    """Attempt a HEAD request, then GET, to retrieve response headers.

    HEAD is preferred because it avoids downloading the response body.
    If the server returns a non-2xx status for HEAD (some servers disallow it),
    the function retries with GET.

    Args:
        url: Absolute URL to request.
        timeout: Request timeout in seconds.

    Returns:
        A :class:`dict` of header name → value pairs, or ``None`` on failure.
    """
    session = requests.Session()
    session.headers.update({"User-Agent": USER_AGENT})

    for method in ("HEAD", "GET"):
        try:
            response = session.request(method, url, timeout=timeout, allow_redirects=True)
            logger.debug(
                "HTTP %s %s → %d", method, url, response.status_code
            )

            if response.status_code >= 500:
                logger.warning(
                    "Server error %d for %s via %s",
                    response.status_code, url, method,
                )
                return None

            if response.status_code >= 400:
                logger.warning(
                    "Client error %d for %s via %s — retrying with GET",
                    response.status_code, url, method,
                )
                if method == "HEAD":
                    continue  # try GET
                return None

            # Success — return headers
            return dict(response.headers)

        except requests.Timeout:
            logger.warning("Timeout reaching %s via %s", url, method)
            return None
        except requests.ConnectionError as exc:
            logger.warning("Connection error for %s via %s: %s", url, method, exc)
            return None
        except requests.RequestException as exc:
            logger.error("Unexpected error for %s via %s: %s", url, method, exc)
            return None

    return None


def _evaluate_policy(
    policy: _HeaderPolicy,
    normalised_headers: Dict[str, str],
) -> HeaderFinding:
    """Evaluate a single *policy* against *normalised_headers*.

    Args:
        policy: The :class:`_HeaderPolicy` descriptor to evaluate.
        normalised_headers: Response headers dict with lowercase keys.

    Returns:
        A fully populated :class:`HeaderFinding`.
    """
    key = policy.name.lower()
    raw_value: Optional[str] = normalised_headers.get(key)
    exists = raw_value is not None

    if not exists:
        return HeaderFinding(
            header_name=policy.name,
            exists=False,
            current_value=None,
            severity=policy.severity,
            recommendation=policy.recommendation,
            status="missing",
        )

    # Header is present — optionally validate the value
    weakness: Optional[str] = None
    if policy.validator is not None:
        weakness = policy.validator(raw_value)

    if weakness:
        return HeaderFinding(
            header_name=policy.name,
            exists=True,
            current_value=raw_value,
            severity=policy.severity,
            recommendation=(
                f"Current value is weak — {weakness}. "
                f"{policy.recommendation}"
            ),
            status="weak",
        )

    return HeaderFinding(
        header_name=policy.name,
        exists=True,
        current_value=raw_value,
        severity=Severity.INFO,
        recommendation="Header is correctly configured.",
        status="present",
    )


def _log_finding(finding: HeaderFinding) -> None:
    """Emit an appropriate log line for *finding*.

    Args:
        finding: The :class:`HeaderFinding` to log.
    """
    if finding.status == "present":
        logger.debug("  ✔ PRESENT  %s: %s", finding.header_name, finding.current_value)
    elif finding.status == "weak":
        logger.warning(
            "  ⚠ WEAK     [%s] %s: %s",
            finding.severity.upper(), finding.header_name, finding.current_value,
        )
    else:
        logger.warning(
            "  ✘ MISSING  [%s] %s",
            finding.severity.upper(), finding.header_name,
        )
