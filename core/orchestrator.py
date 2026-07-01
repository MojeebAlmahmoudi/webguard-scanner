"""
WebGuard Scanner - Scanning Pipeline Orchestrator
==================================================
This module coordinates the complete scanning pipeline for a Scan session.
It implements the exact sequential flow requested by the user:
    Crawler -> Headers -> XSS -> SQLi -> Ports -> Database -> HTML Report
"""

from __future__ import annotations

import logging
from datetime import datetime
from urllib.parse import urlparse
from typing import List, Optional

from database.db import get_session
from database.models import Scan, Finding
from core.crawler import crawl
from core.header_checker import check_headers
from core.ssl_checker import SSLChecker
from core.port_scanner import scan_ports
from core.sql_injection import scan_sqli
from core.xss_scanner import scan_xss
from reports.report_generator import generate_report

# ── Module logger ─────────────────────────────────────────────────────────────
logger = logging.getLogger(__name__)


def run_scan_pipeline(
    scan_id: int,
    selected_modules: List[str],
    max_depth: int = 2,
    engine=None,
) -> None:
    """Run the scanning pipeline for the given scan_id and save findings.

    Follows the strict execution sequence:
        Crawler -> Headers -> XSS -> SQLi -> Ports -> Database -> HTML Report

    Args:
        scan_id: The ID of the Scan session to run.
        selected_modules: List of modules to run ("sql", "xss", "headers", "ports").
        max_depth: Crawl depth (default 2).
        engine: Optional SQLAlchemy engine override (used for test isolation).
    """
    logger.info(
        "Starting scan pipeline for scan_id=%d | modules=%s | max_depth=%d",
        scan_id, selected_modules, max_depth
    )

    # 1. Fetch scan metadata and mark as running
    with get_session(custom_engine=engine) as session:
        scan = session.get(Scan, scan_id)
        if not scan:
            logger.error("Scan session #%d not found. Aborting.", scan_id)
            return
        scan.mark_running()
        target_url = scan.target_url

    # Extract host information
    parsed_url = urlparse(target_url)
    host = parsed_url.hostname or parsed_url.netloc

    findings_to_save: List[Finding] = []
    status = "completed"

    try:
        # Step 1: Crawler (always run if SQL or XSS is selected since they depend on forms)
        forms = []
        if "sql" in selected_modules or "xss" in selected_modules:
            logger.info("Step 1/5: Running Crawler on target: %s (depth=%d)", target_url, max_depth)
            crawl_result = crawl(target_url, max_depth=max_depth)
            forms = crawl_result.forms
            logger.info("Crawler complete. Discovered %d forms.", len(forms))

        # Step 2: HTTP Headers
        if "headers" in selected_modules:
            logger.info("Step 2/5: Checking HTTP security headers against %s", target_url)
            header_findings = check_headers(target_url)
            for h in header_findings:
                if h.status != "present":  # Only record missing or weak headers
                    desc = f"HTTP Security Header '{h.header_name}' is {h.status}. Recommendation: {h.recommendation}"
                    findings_to_save.append(
                        Finding(
                            scan_id=scan_id,
                            category="headers",
                            severity=h.severity,
                            description=desc,
                            evidence=h.current_value or "",
                        )
                    )

        # Step 3: XSS Scanner
        if "xss" in selected_modules and forms:
            logger.info("Step 3/5: Running XSS Scanner against %d forms", len(forms))
            for form in forms:
                xss_findings = scan_xss(form, base_url=target_url)
                for f in xss_findings:
                    if f.verdict != "Not Vulnerable":
                        desc = f"Cross-Site Scripting (XSS) vulnerability ({f.verdict}) discovered in field '{f.field_name}' at form action {f.form_action}."
                        findings_to_save.append(
                            Finding(
                                scan_id=scan_id,
                                category="xss",
                                severity=f.severity,
                                description=desc,
                                evidence=f"Payload: {f.payload_used} | Evidence: {f.evidence}",
                            )
                        )

        # Step 4: SQLi Scanner
        if "sql" in selected_modules and forms:
            logger.info("Step 4/5: Running SQL Injection Scanner against %d forms", len(forms))
            for form in forms:
                sqli_findings = scan_sqli(form, base_url=target_url)
                for f in sqli_findings:
                    if f.severity != "info":
                        desc = f"SQL Injection vulnerability discovered in field '{f.field_name}' at form action {f.form_action}."
                        findings_to_save.append(
                            Finding(
                                scan_id=scan_id,
                                category="sqli",
                                severity=f.severity,
                                description=desc,
                                evidence=f"Payload: {f.payload_used} | Evidence: {f.evidence}",
                            )
                        )

        # Step 5: Port Scanner
        if "ports" in selected_modules:
            logger.info("Step 5/5: Running Port Scanner against %s", host)
            port_findings = scan_ports(host)
            for p in port_findings:
                if p.state == "open" and p.risk != "info":
                    desc = f"Open TCP port {p.port} running service '{p.service}' is exposed. {p.risk_rationale}"
                    findings_to_save.append(
                        Finding(
                            scan_id=scan_id,
                            category="ports",
                            severity=p.risk,
                            description=desc,
                            evidence=f"Service: {p.service} {p.version or ''}".strip(),
                        )
                    )

        # Optional Step: SSL Check (for backward compatibility with Web App/Tests)
        if "ssl" in selected_modules:
            parsed_url = urlparse(target_url)
            scheme = parsed_url.scheme
            if scheme.lower() == "https":
                logger.info("Running optional SSL/TLS Checker against %s", host)
                ssl_checker = SSLChecker(hostname=host)
                ssl_report = ssl_checker.check()
                for f in ssl_report.findings:
                    if f.status != "pass":
                        findings_to_save.append(
                            Finding(
                                scan_id=scan_id,
                                category="ssl",
                                severity=f.severity,
                                description=f"{f.check_name}: {f.detail}",
                                evidence=f"Protocol: {ssl_report.protocol_version} | Cipher: {ssl_report.cipher_suite}",
                            )
                        )

    except Exception as exc:
        logger.exception("Error occurred during scan execution: %s", exc)
        status = "failed"

    # Step 6: Save to Database
    logger.info("Saving findings to database for scan #%d...", scan_id)
    with get_session(custom_engine=engine) as session:
        db_scan = session.get(Scan, scan_id)
        if db_scan:
            for finding in findings_to_save:
                session.add(finding)
            if status == "completed":
                db_scan.mark_completed()
            else:
                db_scan.mark_failed()

    # Step 7: HTML Report Generation
    if status == "completed" or status == "failed":
        try:
            generate_report(scan_id, engine=engine)
            logger.info("HTML report generated successfully for scan #%d", scan_id)
        except Exception as exc:
            logger.error("Failed to generate HTML report for scan #%d: %s", scan_id, exc)
