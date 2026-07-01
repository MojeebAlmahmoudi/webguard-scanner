"""
WebGuard Scanner - Port Scanner Test Suite
==========================================
Unit tests for :mod:`core.port_scanner` using :mod:`pytest` and
:mod:`unittest.mock`. All nmap calls are intercepted — no real scans run.

Test Groups:
    TestPortFinding         – Dataclass construction and defaults
    TestClassifyRisk        – Risk classification per port/state
    TestBuildFinding        – _build_finding() output from nmap port dicts
    TestParseResults        – _parse_scan_results() from mocked scanner objects
    TestRunNmapScan         – _run_nmap_scan() — nmap error handling
    TestScanPorts           – Full public API integration

Run::

    pytest tests/test_port_scanner.py -v
    pytest tests/test_port_scanner.py -v --cov=core.port_scanner --cov-report=term-missing
"""

from __future__ import annotations

from typing import Dict
from unittest.mock import MagicMock, patch, PropertyMock

import pytest

from core.port_scanner import (
    DEFAULT_PORTS,
    DEFAULT_TIMEOUT,
    NmapNotFoundError,
    PortFinding,
    _PORT_RISK,
    _build_finding,
    _classify_risk,
    _parse_scan_results,
    scan_ports,
)


# ══════════════════════════════════════════════════════════════════════════════
# Fixtures & helpers
# ══════════════════════════════════════════════════════════════════════════════

TARGET_HOST = "example.com"


def _nmap_port_info(
    state: str = "open",
    name:  str = "http",
    product: str = "Apache",
    version: str = "2.4.41",
) -> dict:
    """Build a fake nmap port-info dict."""
    return {
        "state":   state,
        "name":    name,
        "product": product,
        "version": version,
        "extrainfo": "",
        "reason":    "syn-ack",
        "conf":      "10",
    }


def _mock_scanner(host_data: Dict[str, dict]) -> MagicMock:
    """Build a mock nmap.PortScanner whose all_hosts() returns *host_data* keys
    and whose __getitem__ returns the matching host entry."""
    scanner = MagicMock()
    scanner.all_hosts.return_value = list(host_data.keys())
    scanner.__getitem__ = MagicMock(side_effect=lambda h: host_data[h])
    return scanner


def _open_port(port: int, service: str = "http") -> dict:
    """Shorthand for a single open port dict."""
    return _nmap_port_info(state="open", name=service)


def _closed_port(port: int, service: str = "http") -> dict:
    return _nmap_port_info(state="closed", name=service, product="", version="")


def _filtered_port(port: int) -> dict:
    return _nmap_port_info(state="filtered", name="", product="", version="")


# ══════════════════════════════════════════════════════════════════════════════
# 1. PortFinding dataclass
# ══════════════════════════════════════════════════════════════════════════════


class TestPortFinding:
    """Tests for :class:`PortFinding` construction."""

    def test_required_fields(self):
        f = PortFinding(port=80, state="open", service="http")
        assert f.port    == 80
        assert f.state   == "open"
        assert f.service == "http"

    def test_default_version_is_empty(self):
        f = PortFinding(port=22, state="open", service="ssh")
        assert f.version == ""

    def test_default_risk_is_info(self):
        f = PortFinding(port=9999, state="open", service="unknown")
        assert f.risk == "info"

    def test_default_risk_rationale_is_empty(self):
        f = PortFinding(port=9999, state="open", service="unknown")
        assert f.risk_rationale == ""

    def test_explicit_risk_and_version(self):
        f = PortFinding(
            port=3306, state="open", service="mysql",
            version="MySQL 8.0", risk="critical",
            risk_rationale="Should not be public",
        )
        assert f.risk           == "critical"
        assert f.version        == "MySQL 8.0"
        assert f.risk_rationale == "Should not be public"


# ══════════════════════════════════════════════════════════════════════════════
# 2. _classify_risk
# ══════════════════════════════════════════════════════════════════════════════


class TestClassifyRisk:
    """Tests for the risk classification helper."""

    def test_mysql_open_is_critical(self):
        risk, rationale = _classify_risk(3306, "open")
        assert risk == "critical"
        assert len(rationale) > 0

    def test_ftp_open_is_high(self):
        risk, _ = _classify_risk(21, "open")
        assert risk == "high"

    def test_smtp_open_is_high(self):
        risk, _ = _classify_risk(25, "open")
        assert risk == "high"

    def test_ssh_open_is_medium(self):
        risk, _ = _classify_risk(22, "open")
        assert risk == "medium"

    def test_http_proxy_open_is_medium(self):
        risk, _ = _classify_risk(8080, "open")
        assert risk == "medium"

    def test_http_open_is_low(self):
        risk, _ = _classify_risk(80, "open")
        assert risk == "low"

    def test_https_open_is_info(self):
        risk, _ = _classify_risk(443, "open")
        assert risk == "info"

    def test_closed_port_is_info_regardless(self):
        risk, rationale = _classify_risk(3306, "closed")
        assert risk == "info"
        assert "closed" in rationale.lower()

    def test_filtered_port_is_info_regardless(self):
        risk, rationale = _classify_risk(21, "filtered")
        assert risk == "info"
        assert "filtered" in rationale.lower()

    def test_unknown_open_port_is_info(self):
        risk, _ = _classify_risk(9999, "open")
        assert risk == "info"

    def test_all_default_ports_have_risk_entry(self):
        """Every port in DEFAULT_PORTS must have an entry in _PORT_RISK."""
        for port in DEFAULT_PORTS:
            assert port in _PORT_RISK, f"Port {port} missing from _PORT_RISK"


# ══════════════════════════════════════════════════════════════════════════════
# 3. _build_finding
# ══════════════════════════════════════════════════════════════════════════════


class TestBuildFinding:
    """Tests for _build_finding() — nmap port dict → PortFinding."""

    def test_open_http_port(self):
        info    = _nmap_port_info("open", "http", "Apache", "2.4.41")
        finding = _build_finding(80, info)
        assert finding.port    == 80
        assert finding.state   == "open"
        assert finding.service == "http"
        assert "Apache" in finding.version
        assert "2.4.41" in finding.version

    def test_open_ssh_port(self):
        info    = _nmap_port_info("open", "ssh", "OpenSSH", "8.2p1")
        finding = _build_finding(22, info)
        assert finding.state   == "open"
        assert finding.service == "ssh"
        assert finding.risk    == "medium"

    def test_open_mysql_is_critical(self):
        info    = _nmap_port_info("open", "mysql", "MySQL", "8.0.23")
        finding = _build_finding(3306, info)
        assert finding.risk == "critical"

    def test_closed_port_risk_is_info(self):
        info    = _nmap_port_info("closed", "http", "", "")
        finding = _build_finding(80, info)
        assert finding.state == "closed"
        assert finding.risk  == "info"

    def test_filtered_port_risk_is_info(self):
        info    = _nmap_port_info("filtered", "", "", "")
        finding = _build_finding(21, info)
        assert finding.risk  == "info"

    def test_version_string_combined(self):
        info    = _nmap_port_info("open", "ssh", "OpenSSH", "7.9p1")
        finding = _build_finding(22, info)
        assert finding.version == "OpenSSH 7.9p1"

    def test_empty_product_version_gives_empty_string(self):
        info    = _nmap_port_info("open", "http", product="", version="")
        finding = _build_finding(80, info)
        assert finding.version == ""

    def test_missing_service_name_defaults_to_unknown(self):
        info = {"state": "open", "name": "", "product": "", "version": ""}
        finding = _build_finding(12345, info)
        assert finding.service == "unknown"

    def test_unknown_port_open_gets_info_risk(self):
        info    = _nmap_port_info("open", "tcpwrapped", "", "")
        finding = _build_finding(9999, info)
        assert finding.risk == "info"

    def test_risk_rationale_not_empty_for_open_known_port(self):
        info    = _nmap_port_info("open", "ftp", "", "")
        finding = _build_finding(21, info)
        assert len(finding.risk_rationale) > 0


# ══════════════════════════════════════════════════════════════════════════════
# 4. _parse_scan_results
# ══════════════════════════════════════════════════════════════════════════════


class TestParseResults:
    """Tests for _parse_scan_results() — parsing mocked nmap scanner."""

    def test_single_open_port(self):
        scanner = _mock_scanner({
            "93.184.216.34": {
                "tcp": {80: _open_port(80, "http")}
            }
        })
        findings = _parse_scan_results(scanner, TARGET_HOST)
        assert len(findings) == 1
        assert findings[0].port  == 80
        assert findings[0].state == "open"

    def test_multiple_ports_sorted_ascending(self):
        scanner = _mock_scanner({
            "93.184.216.34": {
                "tcp": {
                    443:  _open_port(443, "https"),
                    80:   _open_port(80,  "http"),
                    8080: _open_port(8080,"http-proxy"),
                }
            }
        })
        findings = _parse_scan_results(scanner, TARGET_HOST)
        ports = [f.port for f in findings]
        assert ports == sorted(ports)

    def test_no_hosts_returns_empty_list(self):
        scanner = _mock_scanner({})
        findings = _parse_scan_results(scanner, TARGET_HOST)
        assert findings == []

    def test_host_with_no_tcp_data_returns_empty(self):
        scanner = _mock_scanner({
            "93.184.216.34": {}   # no 'tcp' key
        })
        findings = _parse_scan_results(scanner, TARGET_HOST)
        assert findings == []

    def test_closed_port_included_with_info_risk(self):
        scanner = _mock_scanner({
            "93.184.216.34": {
                "tcp": {21: _closed_port(21, "ftp")}
            }
        })
        findings = _parse_scan_results(scanner, TARGET_HOST)
        assert len(findings) == 1
        assert findings[0].state == "closed"
        assert findings[0].risk  == "info"

    def test_filtered_port_included(self):
        scanner = _mock_scanner({
            "93.184.216.34": {
                "tcp": {25: _filtered_port(25)}
            }
        })
        findings = _parse_scan_results(scanner, TARGET_HOST)
        assert findings[0].state == "filtered"

    def test_mixed_open_closed_filtered(self):
        scanner = _mock_scanner({
            "1.2.3.4": {
                "tcp": {
                    22:   _open_port(22,   "ssh"),
                    80:   _closed_port(80, "http"),
                    443:  _filtered_port(443),
                }
            }
        })
        findings = _parse_scan_results(scanner, TARGET_HOST)
        assert len(findings) == 3
        states = {f.port: f.state for f in findings}
        assert states[22]  == "open"
        assert states[80]  == "closed"
        assert states[443] == "filtered"

    def test_all_seven_default_ports_parsed(self):
        tcp_data = {p: _open_port(p) for p in DEFAULT_PORTS}
        scanner  = _mock_scanner({"1.2.3.4": {"tcp": tcp_data}})
        findings = _parse_scan_results(scanner, TARGET_HOST)
        assert len(findings) == len(DEFAULT_PORTS)
        assert {f.port for f in findings} == set(DEFAULT_PORTS)


# ══════════════════════════════════════════════════════════════════════════════
# 5. _run_nmap_scan — nmap error handling
# ══════════════════════════════════════════════════════════════════════════════


class TestRunNmapScan:
    """Tests for _run_nmap_scan() error paths using mocked nmap.PortScanner."""

    @patch("core.port_scanner._nmap_lib")
    def test_raises_nmap_not_found_error(self, mock_nmap):
        """When nmap binary is missing, _run_nmap_scan raises NmapNotFoundError."""
        scanner_instance = MagicMock()
        mock_nmap.PortScanner.return_value = scanner_instance

        # Simulate PortScannerError from nmap library
        mock_nmap.PortScannerError = Exception

        def _raise_not_found(*args, **kwargs):
            raise mock_nmap.PortScannerError("nmap program was not found in path")

        scanner_instance.scan.side_effect = _raise_not_found

        from core.port_scanner import _run_nmap_scan
        with pytest.raises(NmapNotFoundError):
            _run_nmap_scan(TARGET_HOST, "80,443", timeout=5)

    @patch("core.port_scanner._nmap_lib")
    def test_raises_runtime_error_on_other_nmap_error(self, mock_nmap):
        """Other PortScannerError messages become RuntimeError."""
        scanner_instance = MagicMock()
        mock_nmap.PortScanner.return_value = scanner_instance
        mock_nmap.PortScannerError = Exception

        def _raise_other(*args, **kwargs):
            raise mock_nmap.PortScannerError("TCP connect scan failed: permission denied")

        scanner_instance.scan.side_effect = _raise_other

        from core.port_scanner import _run_nmap_scan
        with pytest.raises(RuntimeError):
            _run_nmap_scan(TARGET_HOST, "80", timeout=5)


# ══════════════════════════════════════════════════════════════════════════════
# 6. scan_ports() integration
# ══════════════════════════════════════════════════════════════════════════════


class TestScanPorts:
    """Integration tests for the public scan_ports() function."""

    @patch("core.port_scanner._NMAP_AVAILABLE", False)
    def test_returns_empty_when_nmap_not_installed(self):
        """If python-nmap is unavailable, return [] without raising."""
        result = scan_ports(TARGET_HOST)
        assert result == []

    @patch("core.port_scanner._NMAP_AVAILABLE", True)
    @patch("core.port_scanner._run_nmap_scan")
    def test_returns_findings_from_run_nmap_scan(self, mock_run):
        mock_run.return_value = [
            PortFinding(port=80,  state="open",   service="http",  risk="low"),
            PortFinding(port=443, state="open",   service="https", risk="info"),
            PortFinding(port=22,  state="closed", service="ssh",   risk="info"),
        ]
        findings = scan_ports(TARGET_HOST)
        assert len(findings) == 3

    @patch("core.port_scanner._NMAP_AVAILABLE", True)
    @patch("core.port_scanner._run_nmap_scan")
    def test_returns_empty_on_nmap_not_found_error(self, mock_run):
        mock_run.side_effect = NmapNotFoundError("nmap not in PATH")
        result = scan_ports(TARGET_HOST)
        assert result == []

    @patch("core.port_scanner._NMAP_AVAILABLE", True)
    @patch("core.port_scanner._run_nmap_scan")
    def test_returns_empty_on_unexpected_exception(self, mock_run):
        mock_run.side_effect = RuntimeError("Unexpected nmap crash")
        result = scan_ports(TARGET_HOST)
        assert result == []

    @patch("core.port_scanner._NMAP_AVAILABLE", True)
    @patch("core.port_scanner._run_nmap_scan")
    def test_default_ports_list_used_when_none_provided(self, mock_run):
        mock_run.return_value = []
        scan_ports(TARGET_HOST)
        called_port_str = mock_run.call_args[0][1]  # second positional arg
        expected = ",".join(str(p) for p in sorted(DEFAULT_PORTS))
        assert called_port_str == expected

    @patch("core.port_scanner._NMAP_AVAILABLE", True)
    @patch("core.port_scanner._run_nmap_scan")
    def test_custom_ports_passed_to_nmap(self, mock_run):
        mock_run.return_value = []
        scan_ports(TARGET_HOST, ports=[80, 443])
        called_port_str = mock_run.call_args[0][1]
        assert "80" in called_port_str
        assert "443" in called_port_str

    @patch("core.port_scanner._NMAP_AVAILABLE", True)
    @patch("core.port_scanner._run_nmap_scan")
    def test_custom_timeout_passed_to_nmap(self, mock_run):
        mock_run.return_value = []
        scan_ports(TARGET_HOST, timeout=60)
        called_timeout = mock_run.call_args[0][2]  # third positional arg
        assert called_timeout == 60

    @patch("core.port_scanner._NMAP_AVAILABLE", True)
    @patch("core.port_scanner._run_nmap_scan")
    def test_open_mysql_finding_is_critical(self, mock_run):
        mock_run.return_value = [
            PortFinding(port=3306, state="open", service="mysql", risk="critical"),
        ]
        findings = scan_ports(TARGET_HOST)
        assert findings[0].risk == "critical"

    @patch("core.port_scanner._NMAP_AVAILABLE", True)
    @patch("core.port_scanner._run_nmap_scan")
    def test_no_open_ports_returns_empty_list(self, mock_run):
        mock_run.return_value = []
        findings = scan_ports(TARGET_HOST)
        assert findings == []

    @patch("core.port_scanner._NMAP_AVAILABLE", True)
    @patch("core.port_scanner._run_nmap_scan")
    def test_finding_fields_populated(self, mock_run):
        """Verify all PortFinding fields are accessible on returned objects."""
        mock_run.return_value = [
            PortFinding(
                port=22, state="open", service="ssh",
                version="OpenSSH 8.2p1", risk="medium",
                risk_rationale="Brute-force risk.",
            ),
        ]
        findings = scan_ports(TARGET_HOST)
        f = findings[0]
        assert f.port            == 22
        assert f.state           == "open"
        assert f.service         == "ssh"
        assert f.version         == "OpenSSH 8.2p1"
        assert f.risk            == "medium"
        assert f.risk_rationale  == "Brute-force risk."

    @patch("core.port_scanner._NMAP_AVAILABLE", True)
    @patch("core.port_scanner._run_nmap_scan")
    def test_multiple_open_ports_all_returned(self, mock_run):
        mock_run.return_value = [
            PortFinding(port=21,   state="open", service="ftp",   risk="high"),
            PortFinding(port=22,   state="open", service="ssh",   risk="medium"),
            PortFinding(port=3306, state="open", service="mysql", risk="critical"),
        ]
        findings = scan_ports(TARGET_HOST)
        assert len(findings) == 3
        risks = {f.port: f.risk for f in findings}
        assert risks[21]   == "high"
        assert risks[22]   == "medium"
        assert risks[3306] == "critical"
