"""
WebGuard Scanner - Application Entry Point & CLI
=================================================
This module parses command-line arguments and orchestrates the scanning
pipeline via the console, adhering to the requested sequence:
    Crawler -> Headers -> XSS -> SQLi -> Ports -> Database -> HTML Report

Usage:
    python main.py --target https://example.com [options]
"""

from __future__ import annotations

import argparse
import logging
import sys
from urllib.parse import urlparse
from typing import List

from database.db import init_db, get_session
from database.models import Scan, Finding
from core.orchestrator import run_scan_pipeline

# ── ANSI Terminal Colors ──────────────────────────────────────────────────────
RESET   = "\033[0m"
BOLD    = "\033[1m"
RED     = "\033[31m"
GREEN   = "\033[32m"
YELLOW  = "\033[33m"
BLUE    = "\033[34m"
MAGENTA = "\033[35m"
CYAN    = "\033[36m"


def parse_arguments() -> argparse.Namespace:
    """Parse and validate command-line arguments.

    Returns:
        argparse.Namespace: Parsed CLI arguments.
    """
    parser = argparse.ArgumentParser(
        prog="webguard-scanner",
        description="🛡️  WebGuard Scanner - Professional Web Vulnerability Scanner",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=(
            "Examples:\n"
            "  python main.py --target https://example.com\n"
            "  python main.py --target https://example.com --depth 3 --verbose\n"
            "  python main.py --target https://example.com --output json\n"
        ),
    )

    parser.add_argument(
        "--target",
        type=str,
        required=True,
        metavar="URL",
        help="Target URL to scan (e.g. https://example.com)",
    )
    parser.add_argument(
        "--depth",
        type=int,
        default=2,
        metavar="INT",
        help="Crawl depth for form discovery (default: 2)",
    )
    parser.add_argument(
        "--output",
        type=str,
        choices=["html", "json"],
        default="html",
        help="Report output format (default: html)",
    )
    parser.add_argument(
        "--verbose",
        action="store_true",
        help="Enable verbose logging (DEBUG level)",
    )

    return parser.parse_args()


def main() -> None:
    """Main execution entrypoint for CLI scanner orchestration."""
    args = parse_arguments()

    # 1. Configure logging verbosity
    log_level = logging.DEBUG if args.verbose else logging.INFO
    logging.basicConfig(
        level=log_level,
        format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
        handlers=[logging.StreamHandler(sys.stdout)],
    )

    print(f"\n{BOLD}{CYAN}WebGuard Scanner - Professional Security Auditor{RESET}")
    print(f"{CYAN}{'=' * 60}{RESET}")
    print(f"   Target : {BOLD}{args.target}{RESET}")
    print(f"   Depth  : {BOLD}{args.depth}{RESET}")
    print(f"   Output : {BOLD}{args.output}{RESET}")
    print(f"{CYAN}{'=' * 60}{RESET}\n")

    # 2. Validate URL Target
    try:
        parsed_url = urlparse(args.target)
        if not parsed_url.scheme or not parsed_url.netloc:
            raise ValueError("Target URL must include a scheme (http/https) and host.")
    except Exception as exc:
        print(f"{RED}[!] Invalid target URL input: {exc}{RESET}")
        sys.exit(1)

    # 3. Initialize Database
    try:
        print(f"{BLUE}[*] Initializing local database...{RESET}")
        init_db()
    except Exception as exc:
        print(f"{RED}[!] Failed to initialize database: {exc}{RESET}")
        sys.exit(1)

    # 4. Register Scan Session in Database
    scan_id: int = 0
    try:
        with get_session() as session:
            scan = Scan(target_url=args.target, status="pending")
            session.add(scan)
            session.flush()
            scan_id = scan.id
        print(f"{GREEN}[+] Registered scan session #{scan_id} successfully.{RESET}")
    except Exception as exc:
        print(f"{RED}[!] Database write failed during scan registration: {exc}{RESET}")
        sys.exit(1)

    print(f"{BLUE}[*] Starting auditing pipeline (please wait)...{RESET}")

    # 5. Execute Pipeline (Crawler -> Headers -> XSS -> SQLi -> Ports -> DB -> Report)
    modules = ["headers", "xss", "sql", "ports"]
    try:
        run_scan_pipeline(scan_id, selected_modules=modules, max_depth=args.depth)
    except Exception as exc:
        print(f"{RED}[!] Scanning pipeline aborted with an error: {exc}{RESET}")
        # Ensure the scan status is marked failed in DB
        try:
            with get_session() as session:
                db_scan = session.get(Scan, scan_id)
                if db_scan and db_scan.status != "completed":
                    db_scan.mark_failed()
        except Exception:
            pass
        sys.exit(1)

    # 6. Fetch Results and Print Summary to Terminal
    try:
        with get_session() as session:
            db_scan = session.get(Scan, scan_id)
            if not db_scan:
                print(f"{RED}[!] Failed to retrieve scan results from DB.{RESET}")
                sys.exit(1)

            findings = list(db_scan.findings)
            status = db_scan.status
    except Exception as exc:
        print(f"{RED}[!] Failed to read scan results from DB: {exc}{RESET}")
        sys.exit(1)

    print(f"\n{CYAN}{'-' * 60}{RESET}")
    print(f"{BOLD}Scan Job Summary (Session #{scan_id}){RESET}")
    print(f"{CYAN}{'-' * 60}{RESET}")
    print(f"   Status   : {GREEN if status == 'completed' else RED}{status.upper()}{RESET}")
    print(f"   Findings : {BOLD}{len(findings)}{RESET} detected vulnerabilities")
    print(f"{CYAN}{'-' * 60}{RESET}")

    if findings:
        for i, f in enumerate(findings, 1):
            sev_color = RED if f.severity in ("critical", "high") else (YELLOW if f.severity == "medium" else BLUE)
            print(f"   {i}. [{sev_color}{f.severity.upper()}{RESET}] [{f.category}] {f.description}")
            if f.evidence:
                print(f"      {BOLD}Evidence:{RESET} {f.evidence}")
    else:
        print(f"   {GREEN}[+] No vulnerabilities discovered during this scan session.{RESET}")

    print(f"{CYAN}{'-' * 60}{RESET}")
    print(f"{GREEN}[+] Completed successfully! HTML report generated under: reports/output/{RESET}\n")


if __name__ == "__main__":
    main()
