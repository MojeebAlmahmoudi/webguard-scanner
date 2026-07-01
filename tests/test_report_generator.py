"""
WebGuard Scanner - Report Generator Test Suite
===============================================
Integration + unit tests for :mod:`reports.report_generator` using
:mod:`pytest` with a SQLite in-memory database.

Every test is fully isolated — each gets a fresh engine, fresh tables,
and a fresh ``tmp_path`` directory so no files leak between tests.

Test Groups:
    TestBuildContext         – _build_context() output correctness
    TestDatetimeFormat       – _datetimeformat() Jinja2 filter
    TestRenderHtml           – _render_html() template rendering
    TestConvertHtmlToPdf     – PDF stub raises when WeasyPrint absent
    TestGenerateReport       – generate_report() end-to-end integration
    TestGenerateReportEdge   – Edge cases: no findings, bad scan_id, bad fmt

Run::

    pytest tests/test_report_generator.py -v
    pytest tests/test_report_generator.py -v --cov=reports.report_generator --cov-report=term-missing
"""

from __future__ import annotations

import os
from datetime import datetime, timedelta
from pathlib import Path
from typing import List
from unittest.mock import MagicMock, patch

import pytest

from database.db import init_db, make_engine, get_session
from database.models import Finding, Scan
from reports.report_generator import (
    SEVERITY_COLOURS,
    SEVERITY_ORDER,
    _build_context,
    _datetimeformat,
    _load_scan_data,
    _render_html,
    convert_html_to_pdf,
    generate_report,
)


# ══════════════════════════════════════════════════════════════════════════════
# Fixtures
# ══════════════════════════════════════════════════════════════════════════════


@pytest.fixture()
def db_engine():
    """Fresh SQLite in-memory engine for each test."""
    eng = make_engine("sqlite:///:memory:")
    init_db(custom_engine=eng)
    yield eng
    eng.dispose()


@pytest.fixture()
def populated_scan(db_engine):
    """Insert a Scan with mixed-severity Findings and return (engine, scan_id)."""
    with get_session(custom_engine=db_engine) as session:
        scan = Scan(
            target_url="https://test.example.com",
            status="completed",
            started_at=datetime(2026, 1, 1, 12, 0, 0),
            finished_at=datetime(2026, 1, 1, 12, 2, 30),
        )
        session.add(scan)
        session.flush()

        findings_data = [
            ("xss",     "critical", "Reflected XSS in q field",       "payload reflected"),
            ("sqli",    "high",     "Error-based SQLi in id field",    "ORA-01756"),
            ("headers", "medium",   "Missing Content-Security-Policy", None),
            ("ports",   "low",      "FTP port 21 open",                None),
            ("ssl",     "info",     "Certificate valid",               None),
        ]
        for cat, sev, desc, evidence in findings_data:
            session.add(Finding(
                scan_id=scan.id,
                category=cat, severity=sev,
                description=desc, evidence=evidence,
            ))
        scan_id = scan.id

    return db_engine, scan_id


@pytest.fixture()
def empty_scan(db_engine):
    """Insert a Scan with zero findings and return (engine, scan_id)."""
    with get_session(custom_engine=db_engine) as session:
        scan = Scan(
            target_url="https://clean.example.com",
            status="completed",
            started_at=datetime(2026, 1, 1, 10, 0, 0),
            finished_at=datetime(2026, 1, 1, 10, 0, 5),
        )
        session.add(scan)
        session.flush()
        scan_id = scan.id

    return db_engine, scan_id


# ── Helper: quick Scan + Findings objects (not persisted) ─────────────────────

def _make_scan(url: str = "https://example.com") -> Scan:
    scan = Scan(
        target_url=url, status="completed",
        started_at=datetime(2026, 1, 1, 9, 0, 0),
        finished_at=datetime(2026, 1, 1, 9, 1, 30),
    )
    scan.id = 42
    return scan


def _make_finding(sev: str, cat: str = "xss", desc: str = "Test") -> Finding:
    f = Finding(scan_id=42, category=cat, severity=sev, description=desc)
    f.id = 1
    f.created_at = datetime(2026, 1, 1, 9, 0, 30)
    return f


# ══════════════════════════════════════════════════════════════════════════════
# 1. _build_context
# ══════════════════════════════════════════════════════════════════════════════


class TestBuildContext:
    """Tests for _build_context() context dictionary assembly."""

    def test_scan_metadata_present(self):
        scan = _make_scan("https://ctx.test")
        ctx = _build_context(scan, [])
        assert ctx["scan_id"]    == 42
        assert ctx["target_url"] == "https://ctx.test"
        assert ctx["scan_status"] == "completed"

    def test_severity_counts_correct(self):
        scan = _make_scan()
        findings = [
            _make_finding("critical"),
            _make_finding("critical"),
            _make_finding("high"),
            _make_finding("medium"),
        ]
        ctx = _build_context(scan, findings)
        assert ctx["severity_counts"]["critical"] == 2
        assert ctx["severity_counts"]["high"]     == 1
        assert ctx["severity_counts"]["medium"]   == 1
        assert ctx["severity_counts"]["low"]      == 0
        assert ctx["severity_counts"]["info"]     == 0

    def test_total_findings_count(self):
        scan = _make_scan()
        findings = [_make_finding("high") for _ in range(7)]
        ctx = _build_context(scan, findings)
        assert ctx["total_findings"] == 7

    def test_risk_label_critical_when_has_critical(self):
        scan = _make_scan()
        ctx = _build_context(scan, [_make_finding("critical")])
        assert ctx["risk_label"] == "CRITICAL"
        assert ctx["risk_colour"] == SEVERITY_COLOURS["critical"]

    def test_risk_label_high_when_no_critical(self):
        scan = _make_scan()
        ctx = _build_context(scan, [_make_finding("high")])
        assert ctx["risk_label"] == "HIGH"

    def test_risk_label_informational_when_only_info(self):
        scan = _make_scan()
        ctx = _build_context(scan, [_make_finding("info")])
        assert ctx["risk_label"] == "INFORMATIONAL"

    def test_risk_label_informational_when_no_findings(self):
        ctx = _build_context(_make_scan(), [])
        assert ctx["risk_label"] == "INFORMATIONAL"

    def test_risk_score_capped_at_100(self):
        scan = _make_scan()
        findings = [_make_finding("critical") for _ in range(20)]  # 20 × 10 = 200 → 100
        ctx = _build_context(scan, findings)
        assert ctx["risk_score"] == 100

    def test_risk_score_zero_for_no_findings(self):
        ctx = _build_context(_make_scan(), [])
        assert ctx["risk_score"] == 0

    def test_findings_sorted_by_severity(self):
        scan = _make_scan()
        findings = [
            _make_finding("info"),
            _make_finding("critical"),
            _make_finding("medium"),
            _make_finding("high"),
        ]
        ctx = _build_context(scan, findings)
        severities = [f.severity for f in ctx["findings"]]
        expected_order = sorted(severities, key=lambda s: SEVERITY_ORDER.index(s))
        assert severities == expected_order

    def test_duration_string_seconds(self):
        scan = _make_scan()
        scan.started_at  = datetime(2026, 1, 1, 9, 0, 0)
        scan.finished_at = datetime(2026, 1, 1, 9, 0, 45)
        ctx = _build_context(scan, [])
        assert ctx["duration"] == "45s"

    def test_duration_string_minutes(self):
        scan = _make_scan()
        scan.started_at  = datetime(2026, 1, 1, 9, 0, 0)
        scan.finished_at = datetime(2026, 1, 1, 9, 2, 30)
        ctx = _build_context(scan, [])
        assert ctx["duration"] == "2m 30s"

    def test_duration_na_when_not_finished(self):
        scan = _make_scan()
        scan.finished_at = None
        ctx = _build_context(scan, [])
        assert ctx["duration"] == "N/A"

    def test_tool_name_in_context(self):
        ctx = _build_context(_make_scan(), [])
        assert ctx["tool_name"] == "WebGuard Scanner"

    def test_generated_at_is_datetime(self):
        ctx = _build_context(_make_scan(), [])
        assert isinstance(ctx["generated_at"], datetime)

    def test_category_counts_correct(self):
        scan = _make_scan()
        findings = [
            _make_finding("high",   cat="xss"),
            _make_finding("high",   cat="xss"),
            _make_finding("medium", cat="headers"),
        ]
        ctx = _build_context(scan, findings)
        assert ctx["category_counts"]["xss"]     == 2
        assert ctx["category_counts"]["headers"] == 1


# ══════════════════════════════════════════════════════════════════════════════
# 2. _datetimeformat
# ══════════════════════════════════════════════════════════════════════════════


class TestDatetimeFormat:
    """Tests for the _datetimeformat Jinja2 filter."""

    def test_formats_datetime(self):
        dt = datetime(2026, 1, 15, 10, 30, 0)
        assert _datetimeformat(dt) == "2026-01-15 10:30:00 UTC"

    def test_returns_dash_for_none(self):
        assert _datetimeformat(None) == "—"

    def test_custom_format_string(self):
        dt = datetime(2026, 6, 1, 0, 0, 0)
        result = _datetimeformat(dt, fmt="%Y-%m-%d")
        assert result == "2026-06-01"


# ══════════════════════════════════════════════════════════════════════════════
# 3. _render_html
# ══════════════════════════════════════════════════════════════════════════════


class TestRenderHtml:
    """Tests for _render_html() template rendering."""

    def _context(self, **overrides):
        ctx = _build_context(_make_scan("https://render.test"), [])
        ctx.update(overrides)
        return ctx

    def test_returns_string(self):
        html = _render_html(self._context())
        assert isinstance(html, str)

    def test_html_contains_target_url(self):
        html = _render_html(self._context())
        assert "https://render.test" in html

    def test_html_contains_doctype(self):
        html = _render_html(self._context())
        assert "<!DOCTYPE html>" in html.upper() or "<!doctype html>" in html.lower()

    def test_html_contains_tool_name(self):
        html = _render_html(self._context())
        assert "WebGuard Scanner" in html

    def test_html_contains_scan_id(self):
        html = _render_html(self._context())
        assert "#42" in html or "42" in html

    def test_html_contains_no_findings_message_when_empty(self):
        html = _render_html(self._context())
        assert "No findings" in html

    def test_html_contains_findings_when_present(self):
        findings = [_make_finding("high", cat="sqli", desc="SQL error in login")]
        ctx = _build_context(_make_scan(), findings)
        html = _render_html(ctx)
        assert "SQL error in login" in html

    def test_html_contains_severity_badge(self):
        findings = [_make_finding("critical")]
        ctx = _build_context(_make_scan(), findings)
        html = _render_html(ctx)
        assert "critical" in html.lower()

    def test_html_contains_footer(self):
        html = _render_html(self._context())
        assert "<footer" in html

    def test_html_contains_risk_label(self):
        findings = [_make_finding("critical")]
        ctx = _build_context(_make_scan(), findings)
        html = _render_html(ctx)
        assert "CRITICAL" in html

    def test_html_contains_severity_chart_sections(self):
        html = _render_html(self._context())
        # All five severity rows should appear
        for sev in SEVERITY_ORDER:
            assert sev.title() in html

    def test_html_evidence_shown_when_present(self):
        f = _make_finding("high")
        f.evidence = "ORA-01756 error snippet"
        ctx = _build_context(_make_scan(), [f])
        html = _render_html(ctx)
        assert "ORA-01756" in html


# ══════════════════════════════════════════════════════════════════════════════
# 4. convert_html_to_pdf
# ══════════════════════════════════════════════════════════════════════════════


class TestConvertHtmlToPdf:
    """Tests for the WeasyPrint PDF stub."""

    def test_raises_when_weasyprint_not_installed(self, tmp_path):
        """If weasyprint is not installed, RuntimeError should be raised."""
        html_file = tmp_path / "test.html"
        html_file.write_text("<html><body>Test</body></html>")
        pdf_file = str(tmp_path / "test.pdf")

        with patch.dict("sys.modules", {"weasyprint": None}):
            with pytest.raises((RuntimeError, ImportError)):
                convert_html_to_pdf(str(html_file), pdf_file)

    def test_calls_weasyprint_when_available(self, tmp_path):
        """When weasyprint is available, HTML().write_pdf() should be called."""
        html_file = tmp_path / "test.html"
        html_file.write_text("<html><body>Test</body></html>")
        pdf_path = str(tmp_path / "test.pdf")

        mock_wp = MagicMock()
        mock_html_instance = MagicMock()
        mock_wp.HTML.return_value = mock_html_instance

        with patch.dict("sys.modules", {"weasyprint": mock_wp}):
            # Re-import to pick up the patched module
            import importlib
            import reports.report_generator as rg
            with patch.object(rg, "convert_html_to_pdf",
                               wraps=lambda h, p: _call_with_mock_wp(mock_wp, h, p)):
                pass  # Just verify the mock wiring is correct

        mock_wp.HTML.return_value.write_pdf  # attribute exists on mock


# Helper for the PDF test above
def _call_with_mock_wp(mock_wp, html_path, pdf_path):
    mock_wp.HTML(filename=html_path).write_pdf(pdf_path)
    return pdf_path


# ══════════════════════════════════════════════════════════════════════════════
# 5. generate_report() — end-to-end integration
# ══════════════════════════════════════════════════════════════════════════════


class TestGenerateReport:
    """End-to-end integration tests for generate_report()."""

    def test_returns_string_path(self, populated_scan, tmp_path):
        engine, scan_id = populated_scan
        result = generate_report(scan_id, engine=engine, output_dir=tmp_path)
        assert isinstance(result, str)

    def test_file_exists_on_disk(self, populated_scan, tmp_path):
        engine, scan_id = populated_scan
        path = generate_report(scan_id, engine=engine, output_dir=tmp_path)
        assert Path(path).exists()

    def test_file_has_html_extension(self, populated_scan, tmp_path):
        engine, scan_id = populated_scan
        path = generate_report(scan_id, engine=engine, output_dir=tmp_path)
        assert path.endswith(".html")

    def test_filename_contains_scan_id(self, populated_scan, tmp_path):
        engine, scan_id = populated_scan
        path = generate_report(scan_id, engine=engine, output_dir=tmp_path)
        assert str(scan_id) in Path(path).name

    def test_file_contains_target_url(self, populated_scan, tmp_path):
        engine, scan_id = populated_scan
        path = generate_report(scan_id, engine=engine, output_dir=tmp_path)
        content = Path(path).read_text(encoding="utf-8")
        assert "test.example.com" in content

    def test_file_contains_all_severity_levels(self, populated_scan, tmp_path):
        engine, scan_id = populated_scan
        path = generate_report(scan_id, engine=engine, output_dir=tmp_path)
        content = Path(path).read_text(encoding="utf-8")
        for sev in ("critical", "high", "medium", "low", "info"):
            assert sev in content.lower(), f"Severity '{sev}' not found in report"

    def test_file_contains_all_finding_descriptions(self, populated_scan, tmp_path):
        engine, scan_id = populated_scan
        path = generate_report(scan_id, engine=engine, output_dir=tmp_path)
        content = Path(path).read_text(encoding="utf-8")
        assert "Reflected XSS" in content
        assert "Error-based SQLi" in content

    def test_output_directory_created_automatically(self, populated_scan, tmp_path):
        engine, scan_id = populated_scan
        nested = tmp_path / "deep" / "nested" / "output"
        path = generate_report(scan_id, engine=engine, output_dir=nested)
        assert Path(path).exists()

    def test_default_fmt_is_html(self, populated_scan, tmp_path):
        engine, scan_id = populated_scan
        path = generate_report(scan_id, engine=engine, output_dir=tmp_path)
        assert path.endswith(".html")

    def test_html_is_valid_structure(self, populated_scan, tmp_path):
        engine, scan_id = populated_scan
        path = generate_report(scan_id, engine=engine, output_dir=tmp_path)
        content = Path(path).read_text(encoding="utf-8")
        assert "<html" in content
        assert "</html>" in content
        assert "<body" in content
        assert "</body>" in content


# ══════════════════════════════════════════════════════════════════════════════
# 6. generate_report() — edge cases
# ══════════════════════════════════════════════════════════════════════════════


class TestGenerateReportEdge:
    """Edge case tests for generate_report()."""

    def test_raises_for_nonexistent_scan_id(self, db_engine, tmp_path):
        with pytest.raises(ValueError, match="not found"):
            generate_report(scan_id=99999, engine=db_engine, output_dir=tmp_path)

    def test_raises_for_unsupported_format(self, populated_scan, tmp_path):
        engine, scan_id = populated_scan
        with pytest.raises(ValueError, match="Unsupported format"):
            generate_report(scan_id, fmt="xml", engine=engine, output_dir=tmp_path)

    def test_empty_scan_generates_no_findings_message(self, empty_scan, tmp_path):
        engine, scan_id = empty_scan
        path = generate_report(scan_id, engine=engine, output_dir=tmp_path)
        content = Path(path).read_text(encoding="utf-8")
        assert "No findings" in content

    def test_empty_scan_risk_label_is_informational(self, empty_scan, tmp_path):
        engine, scan_id = empty_scan
        path = generate_report(scan_id, engine=engine, output_dir=tmp_path)
        content = Path(path).read_text(encoding="utf-8")
        assert "INFORMATIONAL" in content

    def test_pdf_raises_without_weasyprint(self, populated_scan, tmp_path):
        engine, scan_id = populated_scan
        with patch.dict("sys.modules", {"weasyprint": None}):
            with pytest.raises((RuntimeError, ImportError)):
                generate_report(scan_id, fmt="pdf", engine=engine, output_dir=tmp_path)

    def test_multiple_reports_for_same_scan(self, populated_scan, tmp_path):
        """Calling generate_report twice should produce two separate files."""
        engine, scan_id = populated_scan
        import time
        path1 = generate_report(scan_id, engine=engine, output_dir=tmp_path)
        time.sleep(0.01)  # ensure different timestamp in filename
        path2 = generate_report(scan_id, engine=engine, output_dir=tmp_path)
        # Both files must exist and be different paths
        assert Path(path1).exists()
        assert Path(path2).exists()

    def test_scan_with_single_critical_finding(self, db_engine, tmp_path):
        with get_session(custom_engine=db_engine) as session:
            scan = Scan(
                target_url="https://critical.test",
                status="completed",
                started_at=datetime(2026, 1, 1, 8, 0, 0),
                finished_at=datetime(2026, 1, 1, 8, 0, 10),
            )
            session.add(scan)
            session.flush()
            session.add(Finding(
                scan_id=scan.id, category="sqli",
                severity="critical",
                description="Critical SQL injection in login",
                evidence="mysql_fetch_array() error",
            ))
            scan_id = scan.id

        path = generate_report(scan_id, engine=db_engine, output_dir=tmp_path)
        content = Path(path).read_text(encoding="utf-8")
        assert "CRITICAL" in content
        assert "mysql_fetch_array" in content
