"""
WebGuard Scanner - Web Interface Test Suite
============================================
Unit/integration tests for the Flask web application in :mod:`web.app`
using Flask's test client and SQLite in-memory DB.
"""

from __future__ import annotations

import json
from unittest.mock import MagicMock, patch

import pytest
from flask import Flask

from database.db import init_db, make_engine, get_session
from database.models import Finding, Scan
from web.app import create_app


@pytest.fixture()
def app():
    """Setup app instance configured with SQLite in-memory engine."""
    # Build engine and tables
    engine = make_engine("sqlite:///:memory:")
    init_db(custom_engine=engine)

    # Patch the engine and get_session in db, orchestrator, and web.app
    with patch("database.db.engine", engine), \
         patch("core.orchestrator.get_session", lambda: get_session(custom_engine=engine)), \
         patch("web.app.get_session", lambda: get_session(custom_engine=engine)), \
         patch("database.db.get_session", lambda: get_session(custom_engine=engine)):
        
        flask_app = create_app()
        flask_app.config["TESTING"] = True
        flask_app.config["SECRET_KEY"] = "test-key"
        flask_app.db_engine = engine

        yield flask_app

    engine.dispose()


@pytest.fixture()
def client(app):
    return app.test_client()


class TestWebapp:
    """Test all app.py routes and error pages."""

    def test_new_scan_form_page(self, client):
        resp = client.get("/")
        assert resp.status_code == 200
        assert b"Audit a Target" in resp.data
        assert b"Target URL" in resp.data

    @patch("web.app.start_background_scan")
    def test_submit_scan_post_redirects_to_results(self, mock_start, client):
        resp = client.post("/", data={"url": "https://test.com", "modules": ["headers", "ssl"]})
        assert resp.status_code == 302
        assert "/scan/1" in resp.headers["Location"]
        mock_start.assert_called_once_with(1, ["headers", "ssl"])

    def test_view_scan_page_not_found(self, client):
        resp = client.get("/scan/9999")
        assert resp.status_code == 404
        assert b"Scan session not found" in resp.data

    def test_view_scan_page_success(self, client):
        # Insert test scan using in-memory engine
        engine = client.application.db_engine
        with get_session(custom_engine=engine) as session:
            scan = Scan(target_url="https://test.com", status="completed")
            session.add(scan)
            session.flush()
            scan_id = scan.id

        resp = client.get(f"/scan/{scan_id}")
        assert resp.status_code == 200
        assert b"https://test.com" in resp.data
        assert b"COMPLETED" in resp.data

    def test_scan_status_api(self, client):
        engine = client.application.db_engine
        with get_session(custom_engine=engine) as session:
            scan = Scan(target_url="https://test.com", status="running")
            session.add(scan)
            session.flush()
            scan_id = scan.id

        resp = client.get(f"/scan/{scan_id}/status")
        assert resp.status_code == 200
        data = json.loads(resp.data.decode("utf-8"))
        assert data["status"] == "running"
        assert data["findings_count"] == 0

    def test_scan_history_page(self, client):
        engine = client.application.db_engine
        with get_session(custom_engine=engine) as session:
            session.add(Scan(target_url="https://a.com", status="completed"))
            session.add(Scan(target_url="https://b.com", status="failed"))

        resp = client.get("/history")
        assert resp.status_code == 200
        assert b"https://a.com" in resp.data
        assert b"https://b.com" in resp.data
        assert b"COMPLETED" in resp.data
        assert b"FAILED" in resp.data

    def test_page_not_found_404(self, client):
        resp = client.get("/some-nonexistent-url-path")
        assert resp.status_code == 404
        assert b"404" in resp.data
        assert b"does not exist" in resp.data

    def test_api_list_scans(self, client):
        engine = client.application.db_engine
        with get_session(custom_engine=engine) as session:
            session.add(Scan(target_url="https://api.test", status="completed"))

        resp = client.get("/api/scans")
        assert resp.status_code == 200
        data = json.loads(resp.data.decode("utf-8"))
        assert len(data) > 0
        assert data[0]["url"] == "https://api.test"

    def test_api_get_scan(self, client):
        engine = client.application.db_engine
        with get_session(custom_engine=engine) as session:
            scan = Scan(target_url="https://api-single.test", status="completed")
            session.add(scan)
            session.flush()
            scan_id = scan.id

        resp = client.get(f"/api/scans/{scan_id}")
        assert resp.status_code == 200
        data = json.loads(resp.data.decode("utf-8"))
        assert data["url"] == "https://api-single.test"
        assert data["status"] == "completed"
