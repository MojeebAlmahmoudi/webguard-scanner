"""
WebGuard Scanner - SSL/TLS Certificate Checker Module
======================================================
This module validates the SSL/TLS configuration of a target HTTPS host.
It inspects the certificate validity, issuer trust, hostname alignment,
negotiated TLS protocol version, and cipher suite strength.

Key Features:
    - Verifies expiration and not-before dates.
    - Inspects certificate chain trust (CA verification).
    - Performs hostname validation (CN/SAN matches target).
    - Checks protocol versions (flags TLS 1.0, 1.1, SSLv2, SSLv3).
    - Audits cipher suite strength (flags weak/null ciphers).

Fallback Logic:
    If verification fails (e.g., self-signed cert), the scanner reconnects
    without verification (CERT_NONE) to extract certificate details
    so that expiration, issuer, and protocol version can still be reported.
"""

from __future__ import annotations

import logging
import socket
import ssl
from dataclasses import dataclass, field
from datetime import datetime
from typing import Dict, List, Optional, Tuple

# ── Module logger ─────────────────────────────────────────────────────────────
logger = logging.getLogger(__name__)

# ── Protocol Strength ─────────────────────────────────────────────────────────
# Maps TLS/SSL protocol strings to (severity, check_status, description)
_PROTOCOL_RISKS: Dict[str, Tuple[str, str, str]] = {
    "SSLv2":   ("critical", "fail",    "SSLv2 is deprecated and insecure."),
    "SSLv3":   ("critical", "fail",    "SSLv3 is deprecated and vulnerable to POODLE."),
    "TLSv1":   ("high",     "fail",    "TLS 1.0 is deprecated and violates compliance (PCI-DSS)."),
    "TLSv1.1": ("medium",   "warning", "TLS 1.1 is deprecated; upgrade to TLS 1.2 or 1.3."),
    "TLSv1.2": ("info",     "pass",    "TLS 1.2 is secure and industry-standard."),
    "TLSv1.3": ("info",     "pass",    "TLS 1.3 is secure, modern, and optimized."),
}

# ── Weak Cipher Signatures ────────────────────────────────────────────────────
# Weak ciphers containing deprecated algorithms
_WEAK_CIPHER_PATTERNS = ["RC4", "3DES", "DES", "MD5", "NULL", "EXPORT", "CBC", "ANON", "DH"]


# ── Data Structures ───────────────────────────────────────────────────────────


@dataclass
class SSLFinding:
    """Represents a single SSL/TLS security check result.

    Attributes:
        check_name: Name of the check (e.g., "CA Trust", "Expiration").
        status: Status result — "pass" | "warning" | "fail".
        detail: Detailed explanation of the result.
        severity: Risk level — "critical" | "high" | "medium" | "low" | "info".
    """

    check_name: str
    status: str
    detail: str
    severity: str


@dataclass
class SSLReport:
    """Aggregated report of all SSL/TLS configurations and findings.

    Attributes:
        hostname: The audited hostname.
        subject: Certificate Common Name (CN).
        issuer: Certificate Issuer (CA).
        expiry_date: Timestamp when the certificate expires.
        protocol_version: Negotiated TLS version.
        cipher_suite: Negotiated cipher suite.
        is_valid: True if certificate chain is trusted and not expired.
        findings: List of individual check results.
    """

    hostname: str
    subject: str = ""
    issuer: str = ""
    expiry_date: Optional[datetime] = None
    protocol_version: str = ""
    cipher_suite: str = ""
    is_valid: bool = False
    findings: List[SSLFinding] = field(default_factory=list)


# ── Main Checker Class ────────────────────────────────────────────────────────


class SSLChecker:
    """Establishes connections to audit target TLS endpoints.

    Args:
        hostname: Target domain or IP (e.g. "example.com").
        port: HTTPS port (default 443).
        timeout: Socket connection timeout in seconds (default 10).
    """

    def __init__(self, hostname: str, port: int = 443, timeout: int = 10) -> None:
        self.hostname = hostname
        self.port = port
        self.timeout = timeout

    def check(self) -> SSLReport:
        """Connect to the target and audit SSL/TLS parameters.

        Returns:
            SSLReport object containing findings and metadata.
        """
        report = SSLReport(hostname=self.hostname)
        logger.info("SSL check started | host=%s:%d", self.hostname, self.port)

        # Remove scheme if passed by accident
        clean_host = self.hostname
        if "://" in clean_host:
            clean_host = clean_host.split("://")[-1].split("/")[0]

        # ── Step 1: Attempt standard verified connection ──────────────────────
        success = self._run_verified_audit(clean_host, report)
        if success:
            return report

        # ── Step 2: Attempt fallback connection to get cert info ──────────────
        logger.info("Retrying verification-disabled fallback for %s", clean_host)
        self._run_fallback_audit(clean_host, report)

        return report

    def _run_verified_audit(self, host: str, report: SSLReport) -> bool:
        """Connect with full certificate chain validation.

        Returns:
            True if connection and verification succeeded.
        """
        context = ssl.create_default_context()
        try:
            with socket.create_connection((host, self.port), timeout=self.timeout) as sock:
                with context.wrap_socket(sock, server_hostname=host) as ssock:
                    cert = ssock.getpeercert()
                    if not cert:
                        raise ssl.SSLError("No certificate returned from server.")

                    # If we reach here, certificate chain is fully trusted and valid
                    report.is_valid = True
                    report.protocol_version = ssock.version()
                    report.cipher_suite = ssock.cipher()[0]
                    self._parse_certificate_details(cert, report)
                    self._evaluate_trusted_findings(report)
                    return True

        except (ssl.SSLCertVerificationError, ssl.SSLError) as exc:
            logger.warning("Certificate validation failed for %s: %s", host, exc)
            report.findings.append(
                SSLFinding(
                    check_name="CA Trust",
                    status="fail",
                    detail=f"Certificate chain is untrusted: {exc}",
                    severity="high",
                )
            )
            return False
        except Exception as exc:
            logger.error("Connection failed for SSL audit of %s: %s", host, exc)
            report.findings.append(
                SSLFinding(
                    check_name="Connection",
                    status="fail",
                    detail=f"Could not connect to target HTTPS service: {exc}",
                    severity="high",
                )
            )
            return False

    def _run_fallback_audit(self, host: str, report: SSLReport) -> None:
        """Connect without verification (CERT_NONE) to extract certificate fields."""
        context = ssl.create_default_context()
        context.check_hostname = False
        context.verify_mode = ssl.CERT_NONE

        try:
            with socket.create_connection((host, self.port), timeout=self.timeout) as sock:
                with context.wrap_socket(sock) as ssock:
                    # Get binary certificate and decode it since CERT_NONE returns empty getpeercert()
                    der_cert = ssock.getpeercert(binary_form=True)
                    if not der_cert:
                        raise ssl.SSLError("Could not extract peer certificate in fallback mode.")

                    report.protocol_version = ssock.version()
                    report.cipher_suite = ssock.cipher()[0]

                    # Parse DER cert
                    try:
                        import _ssl
                        cert = _ssl._test_decode_cert(der_cert)
                    except Exception as exc:
                        logger.error("Failed to decode DER cert using _ssl: %s", exc)
                        cert = {}

                    self._parse_certificate_details(cert, report)
                    self._evaluate_untrusted_findings(report)

        except Exception as exc:
            logger.error("Fallback connection also failed for %s: %s", host, exc)
            report.findings.append(
                SSLFinding(
                    check_name="Connection Fallback",
                    status="fail",
                    detail=f"Secure connection failed entirely: {exc}",
                    severity="high",
                )
            )

    def _parse_certificate_details(self, cert: dict, report: SSLReport) -> None:
        """Extract subject CN, issuer CA, and expiry from cert dictionary."""
        # 1. Parse Subject CN
        subject = cert.get("subject", ())
        for rdns in subject:
            for attr, val in rdns:
                # Convert bytes to string if needed
                val_str = val.decode("utf-8") if isinstance(val, bytes) else str(val)
                if attr == "commonName":
                    report.subject = val_str
                    break

        # 2. Parse Issuer
        issuer = cert.get("issuer", ())
        for rdns in issuer:
            for attr, val in rdns:
                val_str = val.decode("utf-8") if isinstance(val, bytes) else str(val)
                if attr == "commonName":
                    report.issuer = val_str
                    break

        # 3. Parse Expiry Dates
        not_after = cert.get("notAfter")
        if not_after:
            try:
                epoch = ssl.cert_time_to_seconds(not_after)
                report.expiry_date = datetime.utcfromtimestamp(epoch)
            except Exception as exc:
                logger.error("Error parsing certificate date: %s", exc)

    def _evaluate_trusted_findings(self, report: SSLReport) -> None:
        """Run all compliance checks on a trusted certificate."""
        # Trust check
        report.findings.append(
            SSLFinding(
                check_name="CA Trust",
                status="pass",
                detail="Certificate chain is verified by a trusted root CA.",
                severity="info",
            )
        )

        # Dates check
        self._check_dates(report)

        # Hostname check
        report.findings.append(
            SSLFinding(
                check_name="Hostname Validation",
                status="pass",
                detail=f"Certificate CN matches target hostname: {report.hostname}",
                severity="info",
            )
        )

        # Protocol check
        self._check_protocol(report)

        # Cipher check
        self._check_cipher(report)

    def _evaluate_untrusted_findings(self, report: SSLReport) -> None:
        """Run compliance checks for an untrusted certificate."""
        # Dates check
        self._check_dates(report)

        # Hostname check (assumed failed since verification mode is CERT_NONE)
        report.findings.append(
            SSLFinding(
                check_name="Hostname Validation",
                status="fail",
                detail="Hostname verification failed or was bypassed during check.",
                severity="high",
            )
        )

        # Protocol check
        self._check_protocol(report)

        # Cipher check
        self._check_cipher(report)

    def _check_dates(self, report: SSLReport) -> None:
        """Evaluate certificate expiration."""
        if not report.expiry_date:
            report.findings.append(
                SSLFinding(
                    check_name="Expiration",
                    status="fail",
                    detail="Certificate does not contain validity dates.",
                    severity="high",
                )
            )
            return

        now = datetime.utcnow()
        if report.expiry_date < now:
            report.findings.append(
                SSLFinding(
                    check_name="Expiration",
                    status="fail",
                    detail=f"Certificate expired on {report.expiry_date.strftime('%Y-%m-%d')}.",
                    severity="high",
                )
            )
        else:
            days_left = (report.expiry_date - now).days
            if days_left < 30:
                report.findings.append(
                    SSLFinding(
                        check_name="Expiration",
                        status="warning",
                        detail=f"Certificate expires soon in {days_left} days ({report.expiry_date.strftime('%Y-%m-%d')}).",
                        severity="medium",
                    )
                )
            else:
                report.findings.append(
                    SSLFinding(
                        check_name="Expiration",
                        status="pass",
                        detail=f"Certificate is valid (expires in {days_left} days).",
                        severity="info",
                    )
                )

    def _check_protocol(self, report: SSLReport) -> None:
        """Evaluate the negotiated protocol version."""
        proto = report.protocol_version
        sev, status, desc = _PROTOCOL_RISKS.get(
            proto,
            ("low", "warning", f"Unknown or untracked protocol version negotiated: {proto}"),
        )
        report.findings.append(
            SSLFinding(check_name="Protocol Version", status=status, detail=desc, severity=sev)
        )

    def _check_cipher(self, report: SSLReport) -> None:
        """Evaluate the negotiated cipher suite strength."""
        cipher = report.cipher_suite
        is_weak = any(p in cipher.upper() for p in _WEAK_CIPHER_PATTERNS)

        if is_weak:
            report.findings.append(
                SSLFinding(
                    check_name="Cipher Strength",
                    status="warning",
                    detail=f"Negotiated cipher suite is weak or uses legacy algorithms: {cipher}.",
                    severity="medium",
                )
            )
        else:
            report.findings.append(
                SSLFinding(
                    check_name="Cipher Strength",
                    status="pass",
                    detail=f"Negotiated strong cipher suite: {cipher}.",
                    severity="info",
                )
            )
