"""
WebGuard Scanner - SSL Checker Test Suite
===========================================
Unit tests for :mod:`core.ssl_checker` using :mod:`pytest` and
:mod:`unittest.mock`. All network socket connections are mocked.

Test Groups:
    TestSSLFinding       - Dataclass construction
    TestSSLReport        - Aggregated report structure
    TestSSLCheckerChecks - Expiration logic, protocol security, ciphers, and fallbacks
"""

from __future__ import annotations

from datetime import datetime, timedelta
from unittest.mock import MagicMock, patch

import pytest
import ssl

from core.ssl_checker import SSLChecker, SSLFinding, SSLReport


class TestSSLFinding:
    """Test SSLFinding dataclass."""

    def test_construction(self):
        f = SSLFinding(
            check_name="CA Trust",
            status="fail",
            detail="Untrusted issuer",
            severity="high",
        )
        assert f.check_name == "CA Trust"
        assert f.status == "fail"
        assert f.detail == "Untrusted issuer"
        assert f.severity == "high"


class TestSSLReport:
    """Test SSLReport structure."""

    def test_default_values(self):
        r = SSLReport(hostname="example.com")
        assert r.hostname == "example.com"
        assert r.subject == ""
        assert r.issuer == ""
        assert r.expiry_date is None
        assert r.is_valid is False
        assert r.findings == []


class TestSSLChecker:
    """Test SSLChecker functionality with socket and ssl wrapping mocked."""

    @patch("core.ssl_checker.socket.create_connection")
    @patch("core.ssl_checker.ssl.create_default_context")
    def test_check_valid_trusted_cert(self, mock_context, mock_socket):
        # Setup mocks
        mock_sock = MagicMock()
        mock_socket.return_value = mock_sock

        mock_ssock = MagicMock()
        mock_context.return_value.wrap_socket.return_value.__enter__.return_value = mock_ssock

        # Mock cert dictionary
        expiry_dt = datetime.utcnow() + timedelta(days=90)
        mock_ssock.getpeercert.return_value = {
            "subject": ((("commonName", "example.com"),),),
            "issuer": ((("commonName", "Let's Encrypt"),),),
            "notAfter": expiry_dt.strftime("%b %d %H:%M:%S %Y GMT"),
        }
        mock_ssock.version.return_value = "TLSv1.3"
        mock_ssock.cipher.return_value = ("ECDHE-RSA-AES128-GCM-SHA256", "TLSv1.3", 128)

        checker = SSLChecker(hostname="example.com")
        report = checker.check()

        assert report.is_valid is True
        assert report.subject == "example.com"
        assert report.issuer == "Let's Encrypt"
        assert report.protocol_version == "TLSv1.3"
        assert report.cipher_suite == "ECDHE-RSA-AES128-GCM-SHA256"

        # Assert findings details
        check_names = [f.check_name for f in report.findings]
        assert "CA Trust" in check_names
        assert "Expiration" in check_names
        assert "Hostname Validation" in check_names
        assert "Protocol Version" in check_names
        assert "Cipher Strength" in check_names

        # Expiration finding status check
        exp_finding = next(f for f in report.findings if f.check_name == "Expiration")
        assert exp_finding.status == "pass"

    @patch("core.ssl_checker.socket.create_connection")
    @patch("core.ssl_checker.ssl.create_default_context")
    def test_check_expired_cert(self, mock_context, mock_socket):
        # Setup mocks
        mock_sock = MagicMock()
        mock_socket.return_value = mock_sock

        mock_ssock = MagicMock()
        mock_context.return_value.wrap_socket.return_value.__enter__.return_value = mock_ssock

        # Mock cert expired in past
        expiry_dt = datetime.utcnow() - timedelta(days=5)
        mock_ssock.getpeercert.return_value = {
            "subject": ((("commonName", "expired.com"),),),
            "issuer": ((("commonName", "Let's Encrypt"),),),
            "notAfter": expiry_dt.strftime("%b %d %H:%M:%S %Y GMT"),
        }
        mock_ssock.version.return_value = "TLSv1.2"
        mock_ssock.cipher.return_value = ("ECDHE-RSA-AES128-GCM-SHA256", "TLSv1.2", 128)

        checker = SSLChecker(hostname="expired.com")
        report = checker.check()

        assert report.is_valid is True  # standard connection succeeded, expiry check is logic-based
        exp_finding = next(f for f in report.findings if f.check_name == "Expiration")
        assert exp_finding.status == "fail"
        assert "expired" in exp_finding.detail.lower()

    @patch("core.ssl_checker.socket.create_connection")
    @patch("core.ssl_checker.ssl.create_default_context")
    def test_check_self_signed_cert_triggering_fallback(self, mock_context, mock_socket):
        # Setup mocks
        mock_sock = MagicMock()
        mock_socket.return_value = mock_sock

        # Mock first wrap_socket attempt raising SSLCertVerificationError
        mock_ctx1 = MagicMock()
        mock_ctx1.wrap_socket.side_effect = ssl.SSLCertVerificationError("self signed cert")

        # Mock second wrap_socket fallback attempt succeeding
        mock_ctx2 = MagicMock()
        mock_ssock_fallback = MagicMock()
        mock_ctx2.wrap_socket.return_value.__enter__.return_value = mock_ssock_fallback

        mock_context.side_effect = [mock_ctx1, mock_ctx2]

        # cert details for fallback DER decoding
        mock_ssock_fallback.getpeercert.return_value = b"dummy_der_cert"
        mock_ssock_fallback.version.return_value = "TLSv1.2"
        mock_ssock_fallback.cipher.return_value = ("ECDHE-RSA-AES128-GCM-SHA256", "TLSv1.2", 128)

        # Mock DER decoding return dictionary
        expiry_dt = datetime.utcnow() + timedelta(days=90)
        decoded_cert = {
            "subject": ((("commonName", "untrusted.com"),),),
            "issuer": ((("commonName", "untrusted.com"),),),
            "notAfter": expiry_dt.strftime("%b %d %H:%M:%S %Y GMT"),
        }

        # Mock helper class method to return decoded_cert
        with patch("_ssl._test_decode_cert", return_value=decoded_cert):
            checker = SSLChecker(hostname="untrusted.com")
            report = checker.check()

        assert report.is_valid is False  # chain failed trust check
        assert report.subject == "untrusted.com"
        assert report.issuer == "untrusted.com"

        # Assert CA Trust failed
        trust_finding = next(f for f in report.findings if f.check_name == "CA Trust")
        assert trust_finding.status == "fail"

        # Assert Hostname validation is marked fail due to fallback bypass
        host_finding = next(f for f in report.findings if f.check_name == "Hostname Validation")
        assert host_finding.status == "fail"

    @patch("core.ssl_checker.socket.create_connection")
    @patch("core.ssl_checker.ssl.create_default_context")
    def test_check_weak_protocol_and_cipher(self, mock_context, mock_socket):
        # Setup mocks
        mock_sock = MagicMock()
        mock_socket.return_value = mock_sock

        mock_ssock = MagicMock()
        mock_context.return_value.wrap_socket.return_value.__enter__.return_value = mock_ssock

        expiry_dt = datetime.utcnow() + timedelta(days=90)
        mock_ssock.getpeercert.return_value = {
            "subject": ((("commonName", "weak.com"),),),
            "issuer": ((("commonName", "Let's Encrypt"),),),
            "notAfter": expiry_dt.strftime("%b %d %H:%M:%S %Y GMT"),
        }
        mock_ssock.version.return_value = "TLSv1"  # deprecated TLS 1.0
        mock_ssock.cipher.return_value = ("RC4-SHA", "TLSv1", 128)  # weak cipher suite

        checker = SSLChecker(hostname="weak.com")
        report = checker.check()

        proto_finding = next(f for f in report.findings if f.check_name == "Protocol Version")
        assert proto_finding.status == "fail"
        assert proto_finding.severity == "high"

        cipher_finding = next(f for f in report.findings if f.check_name == "Cipher Strength")
        assert cipher_finding.status == "warning"
        assert cipher_finding.severity == "medium"
        assert "weak" in cipher_finding.detail.lower()
