"""
WebGuard Scanner - SQL Injection Scanner Module (Error-Based)
==============================================================
This module detects **Error-Based SQL Injection** vulnerabilities by submitting
safe, non-destructive probe payloads into HTML form fields and examining the
server's HTTP response for database error fingerprints.

.. warning::
    All payloads used here are **read-only probes** — they deliberately trigger
    syntax errors without modifying, deleting, or reading any database data.
    Use this tool only against systems you are authorised to test.

Detection Strategy
------------------
Error-based SQLi relies on the application reflecting database error messages
back to the client when a malformed SQL fragment is injected. Detection
proceeds in two stages per field:

1. **Probe submission** — each payload is submitted in the target field while
   all other fields receive benign placeholder values.
2. **Error fingerprinting** — the response body is scanned for signatures
   matching known database error patterns (MySQL, PostgreSQL, Oracle, SQLite,
   MSSQL, generic JDBC).

Severity Classification
-----------------------
``critical``
    A payload produced a clear, named database error that confirms injection
    **and** reveals the database engine (e.g. ``ORA-01756``, ``mysql_fetch``).

``high``
    A generic SQL syntax error phrase was matched (e.g. ``syntax error``,
    ``quoted string not properly terminated``) — injection is likely but
    the engine is not disclosed.

``info``
    No error signatures found for this field.

Public API::

    from core.sql_injection import scan_sqli, SQLiFinding
    from core.crawler import FormInfo, FormInput

    form = FormInfo(
        page_url="https://example.com/login",
        action="https://example.com/login",
        method="post",
        inputs=[
            FormInput(name="username", input_type="text",     value=None),
            FormInput(name="password", input_type="password", value=None),
        ],
    )
    findings = scan_sqli(form, base_url="https://example.com")
    for f in findings:
        print(f.field_name, f.severity, f.db_engine, f.evidence)
"""

from __future__ import annotations

import logging
import re
from dataclasses import dataclass, field
from typing import Dict, List, Optional, Tuple
from urllib.parse import urljoin

import requests

from core.crawler import FormInfo, FormInput

# ── Module logger ─────────────────────────────────────────────────────────────
logger = logging.getLogger(__name__)

# ── Constants ─────────────────────────────────────────────────────────────────
USER_AGENT: str = "WebGuard-Scanner/1.0 (+https://github.com/webguard-scanner)"
DEFAULT_TIMEOUT: int = 10

# ── Injectable field types (same set as XSS scanner) ─────────────────────────
_INJECTABLE_TYPES: frozenset[str] = frozenset(
    {"text", "search", "email", "url", "tel", "textarea", "hidden", "number", "password"}
)


# ── Error-based SQL Injection payloads ────────────────────────────────────────
# Each entry is a (payload, description) pair.
#
# Design principles:
#   • Uses only a single unmatched quote or invalid syntax to provoke an error.
#   • Never issues UPDATE / DELETE / DROP / INSERT / EXEC.
#   • Does not attempt to read data (no UNION SELECT, no information_schema).
#   • Payloads are short to minimise server-side WAF blocking.
_PAYLOADS: List[Tuple[str, str]] = [
    ("'",           "single quote — triggers syntax error in string context"),
    ('"',           "double quote — triggers syntax error in identifier context"),
    ("'--",         "single quote + comment — closes string and comments rest"),
    ("' OR '1'='1", "classic OR tautology — non-destructive read probe"),
    ("\\",          "backslash — triggers escape sequence error in some DBs"),
    ("';",          "quote + semicolon — statement termination probe"),
]


# ── Database error fingerprints ───────────────────────────────────────────────
# Each tuple: (compiled_regex, human_readable_db_label, severity)
#
# Ordered from most specific (highest confidence) to most generic.
_ERROR_SIGNATURES: List[Tuple[re.Pattern[str], str, str]] = [
    # ── MySQL / MariaDB ──────────────────────────────────────────────────────
    (re.compile(r"mysql_fetch", re.IGNORECASE),
     "MySQL", "critical"),
    (re.compile(r"you have an error in your sql syntax", re.IGNORECASE),
     "MySQL", "critical"),
    (re.compile(r"warning: mysql", re.IGNORECASE),
     "MySQL", "critical"),
    (re.compile(r"MySQLSyntaxErrorException", re.IGNORECASE),
     "MySQL", "critical"),
    (re.compile(r"mysql_numrows\(\)", re.IGNORECASE),
     "MySQL", "critical"),
    (re.compile(r"supplied argument is not a valid mysql", re.IGNORECASE),
     "MySQL", "critical"),

    # ── Oracle ───────────────────────────────────────────────────────────────
    (re.compile(r"ORA-\d{4,5}", re.IGNORECASE),
     "Oracle", "critical"),
    (re.compile(r"quoted string not properly terminated", re.IGNORECASE),
     "Oracle", "critical"),
    (re.compile(r"oracle.*driver", re.IGNORECASE),
     "Oracle", "critical"),

    # ── SQLite ────────────────────────────────────────────────────────────────
    (re.compile(r"sqlite[_\s]error", re.IGNORECASE),
     "SQLite", "critical"),
    (re.compile(r"sqlite3\.operationalerror", re.IGNORECASE),
     "SQLite", "critical"),
    (re.compile(r"unable to open database file", re.IGNORECASE),
     "SQLite", "critical"),
    (re.compile(r"\[SQLITE_ERROR\]", re.IGNORECASE),
     "SQLite", "critical"),

    # ── PostgreSQL ───────────────────────────────────────────────────────────
    (re.compile(r"pg_query\(\)", re.IGNORECASE),
     "PostgreSQL", "critical"),
    (re.compile(r"psql.*error", re.IGNORECASE),
     "PostgreSQL", "critical"),
    (re.compile(r"PostgreSQL.*ERROR", re.IGNORECASE),
     "PostgreSQL", "critical"),
    (re.compile(r"unterminated quoted string at or near", re.IGNORECASE),
     "PostgreSQL", "critical"),

    # ── Microsoft SQL Server ──────────────────────────────────────────────────
    (re.compile(r"microsoft sql server", re.IGNORECASE),
     "MSSQL", "critical"),
    (re.compile(r"odbc sql server driver", re.IGNORECASE),
     "MSSQL", "critical"),
    (re.compile(r"Unclosed quotation mark after the character string", re.IGNORECASE),
     "MSSQL", "critical"),
    (re.compile(r"SqlException", re.IGNORECASE),
     "MSSQL", "critical"),

    # ── JDBC / generic Java DB ───────────────────────────────────────────────
    (re.compile(r"com\.mysql\.jdbc\.exceptions", re.IGNORECASE),
     "MySQL/JDBC", "critical"),
    (re.compile(r"java\.sql\.sqlexception", re.IGNORECASE),
     "Java JDBC", "critical"),

    # ── Generic SQL error phrases ─────────────────────────────────────────────
    # Lower confidence → severity "high" instead of "critical"
    (re.compile(r"sql syntax.*error", re.IGNORECASE),
     "Unknown DB", "high"),
    (re.compile(r"syntax error.*sql", re.IGNORECASE),
     "Unknown DB", "high"),
    (re.compile(r"invalid query", re.IGNORECASE),
     "Unknown DB", "high"),
    (re.compile(r"database error", re.IGNORECASE),
     "Unknown DB", "high"),
    (re.compile(r"sql command not properly ended", re.IGNORECASE),
     "Unknown DB", "high"),
]


# ── Data model ────────────────────────────────────────────────────────────────


@dataclass
class SQLiFinding:
    """Result of an error-based SQL Injection probe on a single form field.

    Attributes:
        field_name: ``name`` attribute of the tested input, or ``"<unnamed>"``
            if absent.
        payload_used: The exact payload string that triggered the finding.
        severity: ``"critical"`` | ``"high"`` | ``"info"``.
        evidence: The matched error text extracted from the response, or a
            message describing what was (not) found.
        db_engine: Identified database engine (e.g. ``"MySQL"``, ``"Oracle"``,
            ``"SQLite"``), or ``"Unknown DB"`` / ``"N/A"`` when not determinable.
        form_action: Absolute URL the form was submitted to.
        form_method: HTTP method used (``"get"`` or ``"post"``).
    """

    field_name: str
    payload_used: str
    severity: str
    evidence: str
    db_engine: str = "N/A"
    form_action: str = ""
    form_method: str = "post"


# ── Public API ────────────────────────────────────────────────────────────────


def scan_sqli(
    form: FormInfo,
    base_url: str,
    timeout: int = DEFAULT_TIMEOUT,
) -> List[SQLiFinding]:
    """Test a single HTML form for Error-Based SQL Injection.

    Iterates over every injectable input field in *form*, submitting each
    payload from :data:`_PAYLOADS` in turn. For each submission, the response
    is scanned against :data:`_ERROR_SIGNATURES`. The most severe finding per
    field is kept (fail-fast on ``"critical"``).

    Args:
        form: A :class:`~core.crawler.FormInfo` describing the form to test.
            Typically produced by :func:`~core.crawler.crawl`.
        base_url: Root URL of the target site used to resolve relative
            ``action`` URLs.
        timeout: Per-request HTTP timeout in seconds. Defaults to ``10``.

    Returns:
        One :class:`SQLiFinding` per injectable field, ordered by field
        discovery order. Fields with no matching error signature get an
        ``"info"`` / ``"Not Vulnerable"`` finding.

    Example::

        findings = scan_sqli(form, base_url="https://example.com")
        critical = [f for f in findings if f.severity == "critical"]
    """
    action_url = _resolve_action(form.action, base_url)
    injectable = _get_injectable_inputs(form)

    if not injectable:
        logger.info(
            "No injectable fields | action=%s | inputs=%d",
            action_url, len(form.inputs),
        )
        return []

    logger.info(
        "SQLi scan started | action=%s | method=%s | injectable=%d",
        action_url, form.method, len(injectable),
    )

    session = _build_session()
    findings: List[SQLiFinding] = []

    for inp in injectable:
        field_name = inp.name or "<unnamed>"
        finding = _test_field(
            field_name=field_name,
            form=form,
            action_url=action_url,
            injectable_inputs=injectable,
            session=session,
            timeout=timeout,
        )
        findings.append(finding)
        logger.info(
            "Field result | field=%s | severity=%s | db=%s",
            field_name, finding.severity, finding.db_engine,
        )

    critical_count = sum(1 for f in findings if f.severity == "critical")
    high_count     = sum(1 for f in findings if f.severity == "high")
    logger.info(
        "SQLi scan complete | action=%s | critical=%d | high=%d | info=%d",
        action_url, critical_count, high_count,
        len(findings) - critical_count - high_count,
    )
    return findings


# ── Private helpers ───────────────────────────────────────────────────────────


def _resolve_action(action: str, base_url: str) -> str:
    """Return an absolute URL for the form's action attribute.

    Args:
        action: Raw ``action`` value from the form (may be relative or absolute).
        base_url: Base URL of the target site.

    Returns:
        Absolute URL string.
    """
    if action.startswith(("http://", "https://")):
        return action
    return urljoin(base_url, action)


def _get_injectable_inputs(form: FormInfo) -> List[FormInput]:
    """Return fields from *form* that accept free-text input.

    Filters out ``submit``, ``checkbox``, ``radio``, ``file``, ``select``,
    and unnamed fields.

    Args:
        form: The :class:`~core.crawler.FormInfo` to filter.

    Returns:
        List of injectable :class:`~core.crawler.FormInput` objects.
    """
    result = [
        inp for inp in form.inputs
        if inp.name and inp.input_type in _INJECTABLE_TYPES
    ]
    logger.debug("Injectable fields: %s", [i.name for i in result])
    return result


def _build_session() -> requests.Session:
    """Create a :class:`requests.Session` with the scanner's ``User-Agent``.

    Returns:
        Configured :class:`requests.Session`.
    """
    session = requests.Session()
    session.headers.update(
        {
            "User-Agent": USER_AGENT,
            "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
        }
    )
    return session


def _build_form_data(
    injectable_inputs: List[FormInput],
    target_field: str,
    payload: str,
) -> Dict[str, str]:
    """Build the form data dict for a single injection attempt.

    The *target_field* receives the *payload*; all other fields get their
    default value or the safe placeholder ``"webguard_test"``.

    Args:
        injectable_inputs: All injectable fields in the form.
        target_field: ``name`` of the field to inject into.
        payload: The SQL probe string.

    Returns:
        Dict mapping field name → value.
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
    """Submit a form and return the raw response body.

    Args:
        action_url: Absolute URL to submit to.
        method: ``"get"`` or ``"post"``.
        data: Form field data.
        session: Active :class:`requests.Session`.
        timeout: Request timeout in seconds.

    Returns:
        Response text on success, or ``None`` on any network / HTTP error.
    """
    try:
        if method == "post":
            resp = session.post(action_url, data=data, timeout=timeout, allow_redirects=True)
        else:
            resp = session.get(action_url, params=data, timeout=timeout, allow_redirects=True)

        if resp.status_code >= 400:
            logger.warning(
                "HTTP %d submitting form | url=%s", resp.status_code, action_url
            )
            return None

        return resp.text

    except requests.Timeout:
        logger.warning("Timeout submitting to %s", action_url)
        return None
    except requests.ConnectionError as exc:
        logger.warning("Connection error submitting to %s: %s", action_url, exc)
        return None
    except requests.RequestException as exc:
        logger.error("Unexpected error submitting to %s: %s", action_url, exc)
        return None


def _fingerprint_errors(html: str) -> Optional[Tuple[str, str, str]]:
    """Scan *html* for known database error signatures.

    Iterates :data:`_ERROR_SIGNATURES` in order (most specific first).
    Returns on the first match.

    Args:
        html: Raw HTML response body.

    Returns:
        A tuple ``(matched_text, db_engine, severity)`` if a signature is
        found, or ``None`` if no error pattern matches.
    """
    for pattern, db_engine, severity in _ERROR_SIGNATURES:
        match = pattern.search(html)
        if match:
            # Extract a short snippet around the match for the evidence field
            start = max(0, match.start() - 30)
            end   = min(len(html), match.end() + 60)
            snippet = html[start:end].strip()
            return (snippet, db_engine, severity)
    return None


def _severity_rank(severity: str) -> int:
    """Map severity string to a numeric rank for comparison.

    Args:
        severity: ``"critical"`` | ``"high"`` | ``"info"``.

    Returns:
        Rank integer: ``2`` = critical, ``1`` = high, ``0`` = info / unknown.
    """
    return {"critical": 2, "high": 1, "info": 0}.get(severity, 0)


def _test_field(
    field_name: str,
    form: FormInfo,
    action_url: str,
    injectable_inputs: List[FormInput],
    session: requests.Session,
    timeout: int,
) -> SQLiFinding:
    """Test a single field against all payloads and return the worst finding.

    Applies each payload in :data:`_PAYLOADS` sequentially. Stops as soon as
    a ``"critical"`` finding is obtained (fail-fast). Returns a safe ``"info"``
    finding if no error signatures are detected.

    Args:
        field_name: ``name`` attribute of the field under test.
        form: Parent :class:`~core.crawler.FormInfo`.
        action_url: Resolved absolute form action URL.
        injectable_inputs: All injectable fields in the form.
        session: Active :class:`requests.Session`.
        timeout: Request timeout in seconds.

    Returns:
        The most severe :class:`SQLiFinding` observed for this field.
    """
    best: Optional[SQLiFinding] = None

    for payload, payload_desc in _PAYLOADS:
        logger.debug(
            "Probing | field=%s | payload=%r (%s)", field_name, payload, payload_desc
        )
        data = _build_form_data(injectable_inputs, field_name, payload)
        html = _submit_form(action_url, form.method, data, session, timeout)

        if html is None:
            continue

        match = _fingerprint_errors(html)
        if match is None:
            # No error found with this payload — try next
            continue

        snippet, db_engine, severity = match
        finding = SQLiFinding(
            field_name=field_name,
            payload_used=payload,
            severity=severity,
            evidence=(
                f"DB error signature matched [{db_engine}]. "
                f"Context: …{snippet}…"
            ),
            db_engine=db_engine,
            form_action=action_url,
            form_method=form.method,
        )

        logger.debug(
            "Error signature hit | field=%s | db=%s | severity=%s | payload=%r",
            field_name, db_engine, severity, payload,
        )

        if best is None or _severity_rank(severity) > _severity_rank(best.severity):
            best = finding

        # Fail-fast on confirmed critical finding
        if severity == "critical":
            break

    # No signatures found → safe info finding
    if best is None:
        best = SQLiFinding(
            field_name=field_name,
            payload_used="",
            severity="info",
            evidence="No SQL error signatures detected in any response.",
            db_engine="N/A",
            form_action=action_url,
            form_method=form.method,
        )

    return best
