"""
WebGuard Scanner - Flask Web Application
==========================================
This module implements the Flask web application using Blueprints,
Bootstrap styling, and background threads to orchestrate asynchronous scans.

Features:
    - Fixed educational disclaimer banner on every page.
    - Flask Blueprints for clean modular routing.
    - `/` (New Scan configuration form).
    - `/scan/<scan_id>` (Real-time polling scan results).
    - `/history` (Scan session history).
    - Custom error handlers (404 / 500 error pages).
    - Asynchronous scanning using Python threading.
"""

from __future__ import annotations

import logging
import os
import threading
from datetime import datetime
from pathlib import Path
from typing import List, Optional

from flask import Blueprint, Flask, jsonify, redirect, render_template, request, url_for

from database.db import get_session, init_db
from database.models import Scan, Finding
from core.orchestrator import run_scan_pipeline

# ── Module logger ─────────────────────────────────────────────────────────────
logger = logging.getLogger(__name__)

# ── Flask Blueprint ───────────────────────────────────────────────────────────
web_bp = Blueprint("web", __name__)


# ── Threading Wrapper ─────────────────────────────────────────────────────────

def start_background_scan(scan_id: int, modules: List[str]) -> None:
    """Launch the scan orchestrator pipeline inside a background thread.

    Args:
        scan_id: DB primary key of the registered Scan.
        modules: List of scanner modules selected by the user.
    """
    thread = threading.Thread(
        target=run_scan_pipeline,
        args=(scan_id, modules),
        daemon=True,
    )
    thread.start()
    logger.info("Background thread spawned for scan #%d.", scan_id)


# ── Blueprint Routes ──────────────────────────────────────────────────────────

@web_bp.route("/", methods=["GET", "POST"])
def new_scan():
    """Route: / - Renders scan creation form and processes submissions."""
    if request.method == "POST":
        target_url = request.form.get("url", "").strip()
        selected_modules = request.form.getlist("modules")

        if not target_url:
            return render_template(
                "scan.html",
                error="Please enter a target URL.",
                url=target_url,
                modules=selected_modules,
            )

        if not selected_modules:
            return render_template(
                "scan.html",
                error="Please select at least one scan module.",
                url=target_url,
                modules=selected_modules,
            )

        # Register scan session in database
        with get_session() as session:
            scan = Scan(target_url=target_url, status="pending")
            session.add(scan)
            session.flush()
            scan_id = scan.id

        # Trigger scanning pipeline in background thread
        start_background_scan(scan_id, selected_modules)

        # Redirect to the results page
        return redirect(url_for("web.view_scan", scan_id=scan_id))

    return render_template("scan.html", url="", modules=["sql", "xss", "headers", "ssl"])


@web_bp.route("/scan/<int:scan_id>", methods=["GET"])
def view_scan(scan_id: int):
    """Route: /scan/<scan_id> - Displays live status and findings of a scan."""
    with get_session() as session:
        scan = session.get(Scan, scan_id)
        if not scan:
            return render_template("error.html", code=404, message="Scan session not found."), 404

        findings = list(scan.findings)
        status = scan.status
        target_url = scan.target_url
        started_at = scan.started_at
        finished_at = scan.finished_at

    return render_template(
        "results.html",
        scan_id=scan_id,
        target_url=target_url,
        status=status,
        findings=findings,
        started_at=started_at,
        finished_at=finished_at,
    )


@web_bp.route("/scan/<int:scan_id>/status", methods=["GET"])
def scan_status_api(scan_id: int):
    """API Endpoint: Returns status and findings count for client-side polling."""
    with get_session() as session:
        scan = session.get(Scan, scan_id)
        if not scan:
            return jsonify({"error": "Scan session not found"}), 404

        findings = [
            {
                "category": f.category,
                "severity": f.severity,
                "description": f.description,
                "evidence": f.evidence or "",
            }
            for f in scan.findings
        ]

        return jsonify(
            {
                "status": scan.status,
                "findings": findings,
                "findings_count": len(findings),
                "duration": scan.duration_seconds,
            }
        )


@web_bp.route("/history", methods=["GET"])
def history():
    """Route: /history - Lists all scan history and basic stats."""
    with get_session() as session:
        scans = session.query(Scan).order_by(Scan.started_at.desc()).all()

        # Compute brief stats
        total_scans = len(scans)
        total_findings = 0
        critical_high = 0

        scan_list_data = []
        for s in scans:
            f_count = len(s.findings)
            total_findings += f_count
            critical_high += sum(1 for f in s.findings if f.severity in ("critical", "high"))

            scan_list_data.append(
                {
                    "id": s.id,
                    "target_url": s.target_url,
                    "status": s.status,
                    "findings_count": f_count,
                    "started_at": s.started_at,
                }
            )

    return render_template(
        "history.html",
        scans=scan_list_data,
        total_scans=total_scans,
        total_findings=total_findings,
        critical_high=critical_high,
    )


@web_bp.route("/report/<int:scan_id>", methods=["GET"])
def download_report(scan_id: int):
    """Route: /report/<scan_id> - Download generated HTML report."""
    # Find generated HTML report file under reports/output
    output_dir = Path(__file__).parent.parent / "reports" / "output"
    # Search for files starting with report_{scan_id}_*.html
    report_files = list(output_dir.glob(f"report_{scan_id}_*.html"))

    if not report_files:
        # If not generated yet, try to generate it now
        try:
            from reports.report_generator import generate_report
            report_path = generate_report(scan_id)
            report_files = [Path(report_path)]
        except Exception as exc:
            logger.error("Could not generate report for download: %s", exc)
            return render_template("error.html", code=404, message="Report file not found."), 404

    # Serve the latest report file found
    latest_report = sorted(report_files, key=os.path.getmtime)[-1]
    with open(latest_report, "r", encoding="utf-8") as f:
        html_content = f.read()

    return html_content


@web_bp.route("/api/scans", methods=["GET"])
def api_list_scans():
    """API: Lists all scans as JSON."""
    with get_session() as session:
        scans = session.query(Scan).order_by(Scan.started_at.desc()).all()
        data = [
            {
                "id": s.id,
                "url": s.target_url,
                "status": s.status,
                "findings_count": len(s.findings),
                "created_at": s.started_at.strftime("%Y-%m-%d %H:%M:%S") if s.started_at else None,
            }
            for s in scans
        ]
    return jsonify(data), 200


@web_bp.route("/api/scans/<int:scan_id>", methods=["GET"])
def api_get_scan(scan_id: int):
    """API: Returns details of a specific scan with findings."""
    with get_session() as session:
        scan = session.get(Scan, scan_id)
        if not scan:
            return jsonify({"error": "Scan not found"}), 404
        data = {
            "id": scan.id,
            "url": scan.target_url,
            "status": scan.status,
            "started_at": scan.started_at.strftime("%Y-%m-%d %H:%M:%S") if scan.started_at else None,
            "finished_at": scan.finished_at.strftime("%Y-%m-%d %H:%M:%S") if scan.finished_at else None,
            "findings_count": len(scan.findings),
            "findings": [
                {
                    "category": f.category,
                    "severity": f.severity,
                    "description": f.description,
                    "evidence": f.evidence or "",
                }
                for f in scan.findings
            ],
        }
    return jsonify(data), 200


# ── Flask App Creation & Initialization ───────────────────────────────────────

def create_app() -> Flask:
    """Create and configure the Flask web application instance.

    Returns:
        Flask application instance.
    """
    app = Flask(
        __name__,
        template_folder="templates",
        static_folder="static",
    )

    app.config["SECRET_KEY"] = os.getenv("SECRET_KEY", "change-me-in-production")
    app.config["DEBUG"] = os.getenv("FLASK_DEBUG", "false").lower() == "true"

    # Initialize Database
    logger.info("Initializing database on web app startup...")
    init_db()

    # Register blueprints
    app.register_blueprint(web_bp)

    # ── Error Handlers ────────────────────────────────────────────────────────

    @app.errorhandler(404)
    def page_not_found(e):
        return render_template(
            "error.html",
            code=404,
            message="The page you are looking for does not exist.",
        ), 404

    @app.errorhandler(500)
    def internal_server_error(e):
        return render_template(
            "error.html",
            code=500,
            message="An unexpected error occurred on the server.",
        ), 500

    return app


# ── Entry Point ───────────────────────────────────────────────────────────────
if __name__ == "__main__":
    app = create_app()
    port = int(os.getenv("PORT", 5000))
    app.run(host="0.0.0.0", port=port, debug=True)
