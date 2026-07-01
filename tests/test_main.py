"""
WebGuard Scanner - CLI Main Test Suite
========================================
Unit tests for the CLI entry point in :mod:`main.py` using mock interfaces.
"""

from __future__ import annotations

import sys
from unittest.mock import MagicMock, patch

import pytest

from main import main, parse_arguments


class TestMainCLI:
    """Test parse_arguments and main orchestration with new options."""

    def test_parse_arguments_defaults(self):
        test_args = ["main.py", "--target", "https://example.com"]
        with patch.object(sys, "argv", test_args):
            args = parse_arguments()
            assert args.target == "https://example.com"
            assert args.depth == 2
            assert args.output == "html"
            assert args.verbose is False

    def test_parse_arguments_custom(self):
        test_args = [
            "main.py",
            "--target", "https://example.com",
            "--depth", "4",
            "--output", "json",
            "--verbose"
        ]
        with patch.object(sys, "argv", test_args):
            args = parse_arguments()
            assert args.target == "https://example.com"
            assert args.depth == 4
            assert args.output == "json"
            assert args.verbose is True

    @patch("main.init_db")
    @patch("main.get_session")
    @patch("main.run_scan_pipeline")
    def test_main_execution_flow(self, mock_pipeline, mock_get_session, mock_init_db):
        test_args = ["main.py", "--target", "https://example.com", "--depth", "3"]
        with patch.object(sys, "argv", test_args):
            # Setup session mock
            session_mock = MagicMock()
            def mock_add(scan_obj):
                scan_obj.id = 123
            session_mock.add.side_effect = mock_add
            mock_get_session.return_value.__enter__.return_value = session_mock

            # Mock Scan instance returned by DB
            mock_scan = MagicMock()
            mock_scan.id = 123
            mock_scan.status = "completed"
            mock_scan.findings = []
            session_mock.get.return_value = mock_scan

            main()

            # Verify init_db and orchestrator pipeline run
            mock_init_db.assert_called_once()
            mock_pipeline.assert_called_once_with(123, selected_modules=["headers", "xss", "sql", "ports"], max_depth=3)
