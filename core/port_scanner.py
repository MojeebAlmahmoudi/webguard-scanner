"""
WebGuard Scanner - Port Scanner Module
=======================================
This module performs targeted TCP port scanning against a hostname or IP
address using the :mod:`nmap` Python library (``python-nmap``), which wraps
the industry-standard **Nmap** tool.

.. warning::
    Port scanning may be illegal without explicit authorisation from the
    system owner. Use this module **only** on targets you are permitted to test.

Ports Scanned by Default
-------------------------
The default target list covers the most security-relevant services:

    ┌──────┬────────────────────────────────────────────────────┐
    │ Port │ Service                                            │
    ├──────┼────────────────────────────────────────────────────┤
    │  21  │ FTP  — often misconfigured, allows anonymous login │
    │  22  │ SSH  — brute-force target if exposed               │
    │  25  │ SMTP — open relay misconfiguration vector          │
    │  80  │ HTTP — unencrypted web traffic                     │
    │ 443  │ HTTPS — encrypted web traffic                      │
    │ 3306 │ MySQL — database should never be internet-facing   │
    │ 8080 │ HTTP-alt — dev/proxy servers often misconfigured   │
    └──────┴────────────────────────────────────────────────────┘

Error Handling
--------------
The module gracefully handles:
    - Nmap binary not installed (``nmap.PortScannerError`` → :class:`NmapNotFoundError`).
    - Scan timeout (configurable, default 30 s per host).
    - Invalid hostname / DNS resolution failures.
    - Any other unexpected nmap exceptions.

In all error cases the function logs the error and returns an empty list
rather than raising, so callers can continue without interruption.

Public API::

    from core.port_scanner import scan_ports, PortFinding

    findings = scan_ports("example.com")
    for f in findings:
        print(f.port, f.state, f.service, f.risk)
"""

from __future__ import annotations

import logging
from dataclasses import dataclass, field
from typing import Dict, List, Optional, Tuple

# python-nmap is an optional dependency — handle import gracefully
try:
    import nmap as _nmap_lib

    _NMAP_AVAILABLE: bool = True
except ImportError:
    _nmap_lib = None  # type: ignore[assignment]
    _NMAP_AVAILABLE: bool = False

# ── Module logger ─────────────────────────────────────────────────────────────
logger = logging.getLogger(__name__)

# ── Default target ports ──────────────────────────────────────────────────────
DEFAULT_PORTS: List[int] = [21, 22, 25, 80, 443, 3306, 8080]

# ── Default timeout ───────────────────────────────────────────────────────────
DEFAULT_TIMEOUT: int = 30   # seconds per host


# ── Risk classification rules ─────────────────────────────────────────────────
# Mapping: port → (risk_level, risk_rationale)
# Ports not listed here default to "info".
_PORT_RISK: Dict[int, Tuple[str, str]] = {
    21:   ("high",   "FTP is unencrypted; anonymous access or credential sniffing risk."),
    22:   ("medium", "SSH exposed to internet; brute-force and misconfiguration risk."),
    25:   ("high",   "SMTP open relay may enable spam/phishing abuse."),
    80:   ("low",    "Unencrypted HTTP — sensitive data may transit in cleartext."),
    443:  ("info",   "HTTPS is expected; verify certificate and cipher configuration."),
    3306: ("critical","MySQL should never be publicly accessible from the internet."),
    8080: ("medium", "HTTP-alt/proxy port; often unintentionally exposed dev servers."),
}


# ── Custom exception ──────────────────────────────────────────────────────────


class NmapNotFoundError(RuntimeError):
    """Raised when the nmap binary is not installed on the system.

    This exception is a clean wrapper around :class:`nmap.PortScannerError`
    to decouple callers from the underlying library exception.
    """


# ── Data model ────────────────────────────────────────────────────────────────


@dataclass
class PortFinding:
    """Represents the scan result for a single TCP port.

    Attributes:
        port: The scanned TCP port number (1–65535).
        state: Nmap port state — ``"open"`` | ``"closed"`` | ``"filtered"``.
        service: Detected service name (e.g. ``"ssh"``, ``"http"``), or
            ``"unknown"`` if nmap could not identify it.
        version: Detected service version string, or ``""`` if unavailable.
        risk: Risk classification — ``"critical"`` | ``"high"`` | ``"medium"``
            | ``"low"`` | ``"info"``. Derived from :data:`_PORT_RISK` for open
            ports; ``"info"`` for closed/filtered.
        risk_rationale: Human-readable explanation of the risk rating.
    """

    port: int
    state: str
    service: str
    version: str = ""
    risk: str = "info"
    risk_rationale: str = ""


# ── Public API ────────────────────────────────────────────────────────────────


def scan_ports(
    target_host: str,
    ports: Optional[List[int]] = None,
    timeout: int = DEFAULT_TIMEOUT,
) -> List[PortFinding]:
    """Scan *target_host* for open TCP ports and return structured findings.

    Performs a TCP connect scan (``-sT``) against each port in *ports* using
    Nmap. Only **open** ports produce non-info findings; closed and filtered
    ports are included for completeness with ``severity="info"``.

    Args:
        target_host: Hostname or IP address to scan
            (e.g. ``"example.com"`` or ``"192.168.1.1"``).
        ports: List of integer port numbers to scan. Defaults to
            :data:`DEFAULT_PORTS` ``[21, 22, 25, 80, 443, 3306, 8080]``.
        timeout: Maximum time in seconds to wait for the scan to complete.
            Defaults to ``30``. Passed to nmap as ``--host-timeout``.

    Returns:
        A :class:`list` of :class:`PortFinding` objects, one per scanned
        port, ordered by port number ascending. Returns an empty list on any
        error (nmap not found, timeout, DNS failure, etc.).

    Raises:
        :class:`NmapNotFoundError`: Re-raised only when called from a context
            that explicitly catches it (see notes below). Callers that do **not**
            catch it will receive an empty list (the error is also logged).

    Note:
        This function **does not raise** by default. All errors are logged and
        result in an empty list. Callers that need to distinguish "nmap missing"
        from "no open ports" should catch :class:`NmapNotFoundError`.

    Example::

        findings = scan_ports("example.com", ports=[80, 443], timeout=10)
        open_ports = [f for f in findings if f.state == "open"]
    """
    if ports is None:
        ports = DEFAULT_PORTS

    port_str = ",".join(str(p) for p in sorted(ports))
    logger.info(
        "Port scan started | host=%s | ports=%s | timeout=%ds",
        target_host, port_str, timeout,
    )

    if not _NMAP_AVAILABLE:
        logger.error(
            "python-nmap is not installed. Install it with: pip install python-nmap"
        )
        return []

    try:
        findings = _run_nmap_scan(target_host, port_str, timeout)
    except NmapNotFoundError as exc:
        logger.error("Nmap binary not found: %s", exc)
        return []
    except Exception as exc:  # noqa: BLE001
        logger.error("Unexpected error during port scan of %s: %s", target_host, exc)
        return []

    open_count = sum(1 for f in findings if f.state == "open")
    logger.info(
        "Port scan complete | host=%s | total=%d | open=%d",
        target_host, len(findings), open_count,
    )
    return findings


# ── Private helpers ───────────────────────────────────────────────────────────


def _run_nmap_scan(
    target_host: str,
    port_str: str,
    timeout: int,
) -> List[PortFinding]:
    """Execute the nmap scan and parse results into :class:`PortFinding` objects.

    Args:
        target_host: Hostname or IP to scan.
        port_str: Comma-separated port numbers (e.g. ``"21,22,80,443"``).
        timeout: Scan timeout in seconds (converted to nmap ``--host-timeout``).

    Returns:
        List of :class:`PortFinding` objects.

    Raises:
        :class:`NmapNotFoundError`: When the nmap binary is absent.
        :class:`Exception`: On any other nmap error (DNS failure, etc.).
    """
    scanner = _nmap_lib.PortScanner()  # type: ignore[union-attr]

    # Nmap arguments:
    #   -sT   → TCP connect scan (works without root/admin privileges)
    #   -sV   → Service version detection
    #   --host-timeout → Abort scan if host takes too long
    #   -T4   → Aggressive timing (faster, suitable for LAN/internet scans)
    nmap_args = f"-sT -sV --host-timeout {timeout}s -T4"

    logger.debug("Running nmap | args=%r | ports=%s", nmap_args, port_str)

    try:
        scanner.scan(hosts=target_host, ports=port_str, arguments=nmap_args)
    except _nmap_lib.PortScannerError as exc:  # type: ignore[union-attr]
        error_msg = str(exc)
        if "nmap program was not found" in error_msg.lower() or \
                "nmap executable" in error_msg.lower():
            raise NmapNotFoundError(
                "Nmap is not installed or not in PATH. "
                "Install from https://nmap.org/download.html"
            ) from exc
        raise RuntimeError(f"Nmap scan failed: {error_msg}") from exc

    return _parse_scan_results(scanner, target_host)


def _parse_scan_results(
    scanner: object,  # nmap.PortScanner
    target_host: str,
) -> List[PortFinding]:
    """Parse a completed nmap scan object into :class:`PortFinding` objects.

    Args:
        scanner: Populated ``nmap.PortScanner`` instance after ``scan()`` call.
        target_host: Original target hostname/IP used for the scan.

    Returns:
        Sorted list of :class:`PortFinding` objects (ascending by port number).
        Returns an empty list if the host was unreachable or produced no data.
    """
    findings: List[PortFinding] = []

    # nmap stores results under the resolved IP — try both the provided
    # hostname and every host discovered in the scan
    all_hosts = scanner.all_hosts()  # type: ignore[union-attr]
    if not all_hosts:
        logger.warning("Nmap returned no host data for %s", target_host)
        return []

    for host in all_hosts:
        host_data = scanner[host]  # type: ignore[index]

        # Only process TCP protocol data
        if "tcp" not in host_data:
            logger.debug("No TCP data for host %s", host)
            continue

        tcp_data = host_data["tcp"]
        for port_num, port_info in sorted(tcp_data.items()):
            finding = _build_finding(port_num, port_info)
            findings.append(finding)
            logger.debug(
                "Port result | host=%s | port=%d | state=%s | service=%s | risk=%s",
                host, port_num, finding.state, finding.service, finding.risk,
            )

    return findings


def _build_finding(port_num: int, port_info: dict) -> PortFinding:
    """Construct a :class:`PortFinding` from a single nmap port entry.

    Args:
        port_num: Integer port number.
        port_info: Dict from nmap result, e.g.:
            ``{"state": "open", "name": "ssh", "product": "OpenSSH", "version": "8.2p1", ...}``

    Returns:
        Populated :class:`PortFinding` instance.
    """
    state   = port_info.get("state",   "unknown")
    service = port_info.get("name",    "unknown") or "unknown"
    product = port_info.get("product", "")
    version = port_info.get("version", "")

    # Build version string only when information is available
    version_str = " ".join(filter(None, [product, version])).strip()

    # Assign risk only to open ports; closed/filtered are non-threatening
    if state == "open":
        risk, rationale = _PORT_RISK.get(
            port_num,
            ("info", "No specific risk classification for this port."),
        )
    else:
        risk      = "info"
        rationale = f"Port is {state} — not currently accessible."

    return PortFinding(
        port=port_num,
        state=state,
        service=service,
        version=version_str,
        risk=risk,
        risk_rationale=rationale,
    )


def _classify_risk(port: int, state: str) -> Tuple[str, str]:
    """Return ``(risk_level, rationale)`` for a port/state combination.

    Exposed as a module-level helper for use in unit tests.

    Args:
        port: Port number.
        state: Nmap state string (``"open"``, ``"closed"``, ``"filtered"``).

    Returns:
        Tuple of ``(risk_level, rationale)`` strings.
    """
    if state != "open":
        return "info", f"Port is {state} — not currently accessible."
    return _PORT_RISK.get(port, ("info", "No specific risk classification for this port."))
