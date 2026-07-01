"""
WebGuard Scanner - Report Generator
=====================================
This module reads a completed :class:`~database.models.Scan` and its
associated :class:`~database.models.Finding` records from the database,
renders a professional HTML report via Jinja2, and saves it to disk.

A stub for future WeasyPrint PDF conversion is included as
:func:`convert_html_to_pdf` — it is intentionally not activated until
the ``weasyprint`` package is installed and the caller opts in.

Public API::

    from reports.report_generator import generate_report

    # Generate HTML report for scan with id=1
    output_path = generate_report(scan_id=1)
    print(f"Report saved to: {output_path}")

    # Generate PDF (requires WeasyPrint installed)
    pdf_path = generate_report(scan_id=1, fmt="pdf")

Functions:
    generate_report(scan_id, fmt, output_dir, engine) → str
    convert_html_to_pdf(html_path, pdf_path)          → str
"""

from __future__ import annotations

import json
import logging
import os
from datetime import datetime
from pathlib import Path
from typing import Any, Dict, List, Optional
from collections import Counter

from jinja2 import Environment, FileSystemLoader, select_autoescape

from database.db import get_session, make_engine
from database.models import Finding, Scan

# ── Module logger ─────────────────────────────────────────────────────────────
logger = logging.getLogger(__name__)

# ── Paths ─────────────────────────────────────────────────────────────────────
_REPORTS_DIR: Path = Path(__file__).parent
_TEMPLATES_DIR: Path = _REPORTS_DIR / "templates"
_DEFAULT_OUTPUT_DIR: Path = _REPORTS_DIR / "output"

# ── Severity display order & colour palette ───────────────────────────────────
SEVERITY_ORDER: List[str] = ["critical", "high", "medium", "low", "info"]
SEVERITY_COLOURS: Dict[str, str] = {
    "critical": "#dc2626",   # red-600
    "high":     "#ea580c",   # orange-600
    "medium":   "#d97706",   # amber-600
    "low":      "#2563eb",   # blue-600
    "info":     "#16a34a",   # green-600
}

# ── Category labels ───────────────────────────────────────────────────────────
CATEGORY_LABELS: Dict[str, str] = {
    "xss":     "Cross-Site Scripting (XSS)",
    "sqli":    "SQL Injection",
    "headers": "HTTP Security Headers",
    "ports":   "Open Ports",
    "ssl":     "SSL/TLS",
    "other":   "Other",
}


# ── Public API ────────────────────────────────────────────────────────────────


def generate_report(
    scan_id: int,
    fmt: str = "html",
    output_dir: Optional[Path | str] = None,
    engine=None,
) -> str:
    """Generate a security scan report for *scan_id* and save it to disk.

    Reads the :class:`~database.models.Scan` and all its
    :class:`~database.models.Finding` records from the database, builds a
    context dict, renders the Jinja2 template, and writes the result to
    ``reports/output/``.

    Args:
        scan_id: Primary key of the :class:`~database.models.Scan` to report.
        fmt: Output format — ``"html"`` (default) or ``"pdf"``.
            PDF generation requires WeasyPrint; see :func:`convert_html_to_pdf`.
        output_dir: Directory to save the report. Defaults to
            ``reports/output/`` relative to this module.
        engine: Optional SQLAlchemy engine override (used by tests to inject
            an in-memory DB).

    Returns:
        Absolute path string of the generated report file.

    Raises:
        :class:`ValueError`: If *scan_id* does not exist in the database,
            or if *fmt* is not ``"html"`` or ``"pdf"``.
        :class:`RuntimeError`: If WeasyPrint is not installed and ``fmt="pdf"``
            is requested.

    Example::

        path = generate_report(scan_id=1)
        # → "G:/Webguard Scanner/reports/output/report_1_20260101_120000.html"
    """
    fmt = fmt.lower()
    if fmt not in ("html", "pdf"):
        raise ValueError(f"Unsupported format: {fmt!r}. Use 'html' or 'pdf'.")

    out_dir = Path(output_dir) if output_dir else _DEFAULT_OUTPUT_DIR
    out_dir.mkdir(parents=True, exist_ok=True)

    logger.info("Generating %s report | scan_id=%d | output_dir=%s", fmt, scan_id, out_dir)

    # ── Load data from DB ─────────────────────────────────────────────────────
    scan, findings = _load_scan_data(scan_id, engine)

    # ── Build template context ────────────────────────────────────────────────
    context = _build_context(scan, findings)

    # ── Render HTML ───────────────────────────────────────────────────────────
    html_content = _render_html(context)

    # ── Determine file paths ──────────────────────────────────────────────────
    timestamp_str = datetime.utcnow().strftime("%Y%m%d_%H%M%S")
    html_filename = f"report_{scan_id}_{timestamp_str}.html"
    html_path = out_dir / html_filename
    html_path.write_text(html_content, encoding="utf-8")
    logger.info("HTML report written => %s", html_path)

    if fmt == "pdf":
        pdf_filename = html_filename.replace(".html", ".pdf")
        pdf_path = out_dir / pdf_filename
        return convert_html_to_pdf(str(html_path), str(pdf_path))

    return str(html_path.resolve())


def convert_html_to_pdf(html_path: str, pdf_path: str) -> str:
    """Convert a rendered HTML report to PDF using WeasyPrint.

    This function is a **forward-compatibility stub**. WeasyPrint is not
    listed as a required dependency; callers must install it separately::

        pip install weasyprint

    Args:
        html_path: Absolute path to the source HTML file.
        pdf_path: Absolute path where the PDF should be written.

    Returns:
        Absolute path string of the generated PDF file.

    Raises:
        :class:`RuntimeError`: If WeasyPrint is not installed.

    Example::

        pdf = convert_html_to_pdf(
            "/reports/output/report_1.html",
            "/reports/output/report_1.pdf",
        )
    """
    try:
        import weasyprint  # type: ignore[import]
    except ImportError as exc:
        raise RuntimeError(
            "WeasyPrint is not installed. "
            "Install it with: pip install weasyprint\n"
            "See https://doc.courtbouillon.org/weasyprint/stable/first_steps.html"
        ) from exc

    logger.info("Converting HTML => PDF | source=%s | dest=%s", html_path, pdf_path)
    weasyprint.HTML(filename=html_path).write_pdf(pdf_path)
    logger.info("PDF report written => %s", pdf_path)
    return str(Path(pdf_path).resolve())


# ── Private helpers ───────────────────────────────────────────────────────────


def _load_scan_data(
    scan_id: int,
    engine=None,
) -> tuple[Scan, List[Finding]]:
    """Load a Scan and its Findings from the database.

    Args:
        scan_id: PK of the scan to load.
        engine: Optional engine override.

    Returns:
        Tuple of (Scan, list[Finding]).

    Raises:
        ValueError: If no Scan with *scan_id* exists.
    """
    with get_session(custom_engine=engine) as session:
        scan = session.get(Scan, scan_id)
        if scan is None:
            raise ValueError(f"Scan with id={scan_id} not found in the database.")

        # Eagerly load findings while session is open
        findings: List[Finding] = list(scan.findings)

    logger.debug(
        "Loaded scan | id=%d | url=%s | findings=%d",
        scan.id, scan.target_url, len(findings),
    )
    return scan, findings


def _build_context(scan: Scan, findings: List[Finding]) -> Dict[str, Any]:
    """Assemble the Jinja2 template context dictionary.

    Args:
        scan: The parent :class:`~database.models.Scan` record.
        findings: All associated :class:`~database.models.Finding` records.

    Returns:
        Dict with all variables needed by the HTML template.
    """
    # ── Severity summary ──────────────────────────────────────────────────────
    severity_counts: Dict[str, int] = {sev: 0 for sev in SEVERITY_ORDER}
    for f in findings:
        if f.severity in severity_counts:
            severity_counts[f.severity] += 1

    # ── Category summary ──────────────────────────────────────────────────────
    category_counts = Counter(f.category for f in findings)

    # ── Risk score (weighted) ─────────────────────────────────────────────────
    weights = {"critical": 10, "high": 7, "medium": 4, "low": 1, "info": 0}
    risk_score = sum(weights.get(f.severity, 0) for f in findings)
    risk_score = min(risk_score, 100)   # cap at 100

    # ── Overall risk label ────────────────────────────────────────────────────
    if severity_counts["critical"] > 0:
        risk_label = "CRITICAL"
        risk_colour = SEVERITY_COLOURS["critical"]
    elif severity_counts["high"] > 0:
        risk_label = "HIGH"
        risk_colour = SEVERITY_COLOURS["high"]
    elif severity_counts["medium"] > 0:
        risk_label = "MEDIUM"
        risk_colour = SEVERITY_COLOURS["medium"]
    elif severity_counts["low"] > 0:
        risk_label = "LOW"
        risk_colour = SEVERITY_COLOURS["low"]
    else:
        risk_label = "INFORMATIONAL"
        risk_colour = SEVERITY_COLOURS["info"]

    # ── Findings sorted by severity ───────────────────────────────────────────
    sorted_findings = sorted(
        findings,
        key=lambda f: SEVERITY_ORDER.index(f.severity)
        if f.severity in SEVERITY_ORDER else len(SEVERITY_ORDER),
    )

    # ── Duration ──────────────────────────────────────────────────────────────
    duration_str: str = "N/A"
    if scan.started_at and scan.finished_at:
        delta = scan.finished_at - scan.started_at
        total_s = int(delta.total_seconds())
        if total_s < 60:
            duration_str = f"{total_s}s"
        else:
            duration_str = f"{total_s // 60}m {total_s % 60}s"

    return {
        # Scan metadata
        "scan_id":        scan.id,
        "target_url":     scan.target_url,
        "scan_status":    scan.status,
        "started_at":     scan.started_at,
        "finished_at":    scan.finished_at,
        "duration":       duration_str,
        "generated_at":   datetime.utcnow(),

        # Findings data
        "findings":          sorted_findings,
        "total_findings":    len(findings),

        # Summary data
        "severity_counts":   severity_counts,
        "severity_order":    SEVERITY_ORDER,
        "severity_colours":  SEVERITY_COLOURS,
        "category_counts":   dict(category_counts),
        "category_labels":   CATEGORY_LABELS,

        # Risk assessment
        "risk_score":    risk_score,
        "risk_label":    risk_label,
        "risk_colour":   risk_colour,

        # Branding
        "tool_name":    "WebGuard Scanner",
        "tool_version": "1.0.0",
        "tool_url":     "https://github.com/webguard-scanner",
    }


def _render_html(context: Dict[str, Any]) -> str:
    """Render the HTML report template with *context*.

    Args:
        context: Template variable dict produced by :func:`_build_context`.

    Returns:
        Rendered HTML string.
    """
    env = Environment(
        loader=FileSystemLoader(str(_TEMPLATES_DIR)),
        autoescape=select_autoescape(["html", "xml"]),
        trim_blocks=True,
        lstrip_blocks=True,
    )

    # Register custom filters
    env.filters["severity_colour"] = lambda sev: SEVERITY_COLOURS.get(sev, "#6b7280")
    env.filters["category_label"]  = lambda cat: CATEGORY_LABELS.get(cat, cat.title())
    env.filters["datetimeformat"]  = _datetimeformat

    template = env.get_template("report.html")
    return template.render(**context)


def _datetimeformat(value: Optional[datetime], fmt: str = "%Y-%m-%d %H:%M:%S UTC") -> str:
    """Jinja2 filter: format a datetime object as a human-readable string.

    Args:
        value: The datetime to format, or ``None``.
        fmt: strftime format string.

    Returns:
        Formatted string, or ``"—"`` if *value* is ``None``.
    """
    if value is None:
        return "—"
    return value.strftime(fmt)
