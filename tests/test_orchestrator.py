"""
WebGuard Scanner - Orchestrator Test Suite
============================================
Unit tests for the scan orchestrator pipeline in :mod:`core.orchestrator`
using mock interfaces for the underlying checks and a SQLite in-memory DB.
"""

from __future__ import annotations

from datetime import datetime
from unittest.mock import MagicMock, patch

import pytest

from database.db import init_db, make_engine, get_session
from database.models import Finding, Scan
from core.orchestrator import run_scan_pipeline
from core.crawler import CrawlResult, FormInfo, FormInput


@pytest.fixture()
def db_engine():
    """Fresh SQLite in-memory engine for each test."""
    eng = make_engine("sqlite:///:memory:")
    init_db(custom_engine=eng)
    yield eng
    eng.dispose()


class TestOrchestrator:
    """Test standard scan pipeline orchestration."""

    @patch("core.orchestrator.crawl")
    @patch("core.orchestrator.check_headers")
    @patch("core.orchestrator.SSLChecker")
    @patch("core.orchestrator.scan_ports")
    @patch("core.orchestrator.scan_sqli")
    @patch("core.orchestrator.scan_xss")
    @patch("core.orchestrator.generate_report")
    def test_run_scan_pipeline_success(
        self,
        mock_report,
        mock_xss,
        mock_sqli,
        mock_ports,
        mock_ssl,
        mock_headers,
        mock_crawl,
        db_engine,
    ):
        # Create a new scan in DB
        with get_session(custom_engine=db_engine) as session:
            scan = Scan(target_url="https://target.com", status="pending")
            session.add(scan)
            session.flush()
            scan_id = scan.id

        # Mock Crawler to return one form
        form = FormInfo(
            page_url="https://target.com",
            action="https://target.com/login",
            method="post",
            inputs=[FormInput(name="username", input_type="text", value=None)]
        )
        mock_crawl.return_value = CrawlResult(urls=["https://target.com"], forms=[form])

        # Mock Headers Checker
        h_finding = MagicMock()
        h_finding.header_name = "X-Frame-Options"
        h_finding.status = "missing"
        h_finding.severity = "medium"
        h_finding.recommendation = "Add DENY"
        h_finding.current_value = None
        mock_headers.return_value = [h_finding]

        # Mock SSL Checker
        ssl_instance = MagicMock()
        mock_ssl.return_value = ssl_instance
        ssl_report = MagicMock()
        ssl_report.protocol_version = "TLSv1"
        ssl_report.cipher_suite = "RC4-SHA"
        ssl_finding = MagicMock()
        ssl_finding.check_name = "Protocol Version"
        ssl_finding.status = "fail"
        ssl_finding.severity = "high"
        ssl_finding.detail = "TLS 1.0 is weak"
        ssl_report.findings = [ssl_finding]
        ssl_instance.check.return_value = ssl_report

        # Mock Port Scanner
        port_finding = MagicMock()
        port_finding.port = 3306
        port_finding.state = "open"
        port_finding.service = "mysql"
        port_finding.version = "8.0"
        port_finding.risk = "critical"
        port_finding.risk_rationale = "MySQL should not be exposed."
        mock_ports.return_value = [port_finding]

        # Mock SQLi Scanner
        sqli_finding = MagicMock()
        sqli_finding.field_name = "username"
        sqli_finding.severity = "critical"
        sqli_finding.payload_used = "'"
        sqli_finding.evidence = "syntax error near username"
        sqli_finding.form_action = "https://target.com/login"
        mock_sqli.return_value = [sqli_finding]

        # Mock XSS Scanner
        xss_finding = MagicMock()
        xss_finding.verdict = "Vulnerable"
        xss_finding.field_name = "username"
        xss_finding.severity = "high"
        xss_finding.payload_used = "<script>alert(1)</script>"
        xss_finding.evidence = "verbatim reflection"
        xss_finding.form_action = "https://target.com/login"
        mock_xss.return_value = [xss_finding]

        # Execute orchestrator
        modules = ["headers", "ssl", "ports", "sql", "xss"]
        run_scan_pipeline(scan_id, selected_modules=modules, engine=db_engine)

        # Verify DB updates
        with get_session(custom_engine=db_engine) as session:
            db_scan = session.get(Scan, scan_id)
            assert db_scan.status == "completed"
            assert db_scan.finished_at is not None
            assert len(db_scan.findings) == 5

            # Group findings by category
            categories = [f.category for f in db_scan.findings]
            assert "headers" in categories
            assert "ssl" in categories
            assert "ports" in categories
            assert "sqli" in categories
            assert "xss" in categories

        # Verify report generation called
        mock_report.assert_called_once_with(scan_id, engine=db_engine)
