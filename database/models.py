"""
WebGuard Scanner - ORM Models
==============================
Defines the two core SQLAlchemy ORM models used to persist scan results:

``Scan``
    Represents a complete scanning session against a single target URL.
    Tracks lifecycle (start time, finish time, status) and owns a
    one-to-many collection of :class:`Finding` records.

``Finding``
    Represents a single vulnerability or security observation produced
    by any of the scanner modules (XSS, SQLi, headers, ports, SSL).
    Always belongs to exactly one :class:`Scan`.

Table Schema
------------
::

    ┌───────────────────────────────────────────────────────────────┐
    │  scans                                                        │
    ├──────────────┬───────────────────────────────────────────────┤
    │  id          │  INTEGER PK AUTOINCREMENT                     │
    │  target_url  │  TEXT NOT NULL                                │
    │  started_at  │  DATETIME NOT NULL  (default: utcnow)         │
    │  finished_at │  DATETIME NULLABLE                            │
    │  status      │  VARCHAR(20) NOT NULL  (default: "pending")   │
    └──────────────┴───────────────────────────────────────────────┘

    ┌───────────────────────────────────────────────────────────────┐
    │  findings                                                     │
    ├──────────────┬───────────────────────────────────────────────┤
    │  id          │  INTEGER PK AUTOINCREMENT                     │
    │  scan_id     │  INTEGER FK → scans.id  NOT NULL              │
    │  category    │  VARCHAR(50) NOT NULL                         │
    │  severity    │  VARCHAR(20) NOT NULL                         │
    │  description │  TEXT NOT NULL                                │
    │  evidence    │  TEXT NULLABLE                                │
    │  created_at  │  DATETIME NOT NULL  (default: utcnow)         │
    └──────────────┴───────────────────────────────────────────────┘

Status values for ``Scan.status``:
    ``pending``    – scan queued, not yet started
    ``running``    – scan in progress
    ``completed``  – scan finished successfully
    ``failed``     – scan aborted due to an error

Category values for ``Finding.category``:
    ``xss``       – Cross-Site Scripting
    ``sqli``      – SQL Injection
    ``headers``   – HTTP security headers
    ``ports``     – Open ports
    ``ssl``       – SSL/TLS certificate issues
    ``other``     – Miscellaneous

Severity values for ``Finding.severity``:
    ``critical`` | ``high`` | ``medium`` | ``low`` | ``info``

Usage::

    from database.db import init_db, get_session, make_engine
    from database.models import Scan, Finding

    engine = make_engine("sqlite:///:memory:")
    init_db(engine)

    with get_session(engine) as session:
        scan = Scan(target_url="https://example.com")
        session.add(scan)
        session.flush()  # populate scan.id

        finding = Finding(
            scan_id=scan.id,
            category="xss",
            severity="high",
            description="Reflected XSS in 'q' parameter",
            evidence="<script>alert(1)</script> reflected in response",
        )
        session.add(finding)
    # Both records committed on context-manager exit
"""

from __future__ import annotations

from datetime import datetime
from typing import List, Optional

from sqlalchemy import (
    Column,
    DateTime,
    ForeignKey,
    Integer,
    String,
    Text,
    func,
)
from sqlalchemy.orm import relationship, Mapped

from database.db import Base


# ── Allowed values (for documentation; not enforced at DB level) ──────────────
SCAN_STATUSES = ("pending", "running", "completed", "failed")
FINDING_CATEGORIES = ("xss", "sqli", "headers", "ports", "ssl", "other")
FINDING_SEVERITIES = ("critical", "high", "medium", "low", "info")


# ── Models ────────────────────────────────────────────────────────────────────


class Scan(Base):
    """ORM model for the ``scans`` table.

    Represents a complete security scanning session against a single target.

    Attributes:
        id: Auto-incrementing integer primary key.
        target_url: The URL that was scanned (e.g. ``"https://example.com"``).
        started_at: UTC timestamp when the scan began. Defaults to the current
            time at INSERT.
        finished_at: UTC timestamp when the scan finished. ``None`` while the
            scan is still ``pending`` or ``running``.
        status: Lifecycle state of the scan. One of:
            ``"pending"`` | ``"running"`` | ``"completed"`` | ``"failed"``.
        findings: Back-populated list of all :class:`Finding` records
            associated with this scan. Deleting a ``Scan`` cascades to its
            findings.

    Example::

        scan = Scan(target_url="https://example.com", status="running")
        session.add(scan)
        session.flush()
        print(scan.id)       # 1
        print(scan.status)   # "running"
    """

    __tablename__ = "scans"

    # ── Columns ───────────────────────────────────────────────────────────────
    id = Column(
        Integer,
        primary_key=True,
        autoincrement=True,
        doc="Auto-incrementing primary key.",
    )
    target_url = Column(
        Text,
        nullable=False,
        doc="The target URL for this scan (e.g. 'https://example.com').",
    )
    started_at = Column(
        DateTime,
        nullable=False,
        default=datetime.utcnow,
        doc="UTC timestamp when the scan was initiated.",
    )
    finished_at = Column(
        DateTime,
        nullable=True,
        default=None,
        doc="UTC timestamp when the scan completed or failed. NULL if still running.",
    )
    status = Column(
        String(20),
        nullable=False,
        default="pending",
        doc="Lifecycle status: pending | running | completed | failed.",
    )

    # ── Relationships ─────────────────────────────────────────────────────────
    findings: Mapped[List["Finding"]] = relationship(
        "Finding",
        back_populates="scan",
        cascade="all, delete-orphan",
        lazy="select",
        doc="All vulnerability findings associated with this scan.",
    )

    # ── Helpers ───────────────────────────────────────────────────────────────

    def __repr__(self) -> str:
        return (
            f"<Scan id={self.id!r} url={self.target_url!r} "
            f"status={self.status!r}>"
        )

    def mark_running(self) -> None:
        """Set status to ``'running'`` and record the current UTC time.

        Convenience method to avoid repeating the same two-field update
        throughout the codebase.
        """
        self.status = "running"
        self.started_at = datetime.utcnow()

    def mark_completed(self) -> None:
        """Set status to ``'completed'`` and record the finish timestamp."""
        self.status = "completed"
        self.finished_at = datetime.utcnow()

    def mark_failed(self) -> None:
        """Set status to ``'failed'`` and record the finish timestamp."""
        self.status = "failed"
        self.finished_at = datetime.utcnow()

    @property
    def duration_seconds(self) -> Optional[float]:
        """Return scan duration in seconds, or ``None`` if not yet finished.

        Returns:
            Float seconds between ``started_at`` and ``finished_at``,
            or ``None`` if ``finished_at`` is not set.
        """
        if self.started_at and self.finished_at:
            return (self.finished_at - self.started_at).total_seconds()
        return None

    @property
    def findings_count(self) -> int:
        """Return the total number of findings for this scan.

        Returns:
            Integer count of associated :class:`Finding` records.
        """
        return len(self.findings)

    def findings_by_severity(self, severity: str) -> List["Finding"]:
        """Return all findings with a specific severity level.

        Args:
            severity: One of ``"critical"``, ``"high"``, ``"medium"``,
                ``"low"``, ``"info"``.

        Returns:
            Filtered list of :class:`Finding` objects.
        """
        return [f for f in self.findings if f.severity == severity]


class Finding(Base):
    """ORM model for the ``findings`` table.

    Represents a single security observation produced by a scanner module
    during a :class:`Scan` session.

    Attributes:
        id: Auto-incrementing integer primary key.
        scan_id: Foreign key referencing :attr:`Scan.id`. Deleting the
            parent ``Scan`` cascades the deletion to this finding.
        category: Scanner module that produced this finding. One of:
            ``"xss"`` | ``"sqli"`` | ``"headers"`` | ``"ports"`` | ``"ssl"``
            | ``"other"``.
        severity: Risk level. One of:
            ``"critical"`` | ``"high"`` | ``"medium"`` | ``"low"`` | ``"info"``.
        description: Human-readable description of the finding.
        evidence: Optional raw evidence snippet (e.g. reflected payload,
            error message, nmap banner).
        created_at: UTC timestamp when this finding was recorded.
        scan: Back-reference to the parent :class:`Scan` object.

    Example::

        finding = Finding(
            scan_id=1,
            category="sqli",
            severity="critical",
            description="Error-based SQLi in 'id' parameter",
            evidence="ORA-01756: quoted string not properly terminated",
        )
        session.add(finding)
    """

    __tablename__ = "findings"

    # ── Columns ───────────────────────────────────────────────────────────────
    id = Column(
        Integer,
        primary_key=True,
        autoincrement=True,
        doc="Auto-incrementing primary key.",
    )
    scan_id = Column(
        Integer,
        ForeignKey("scans.id", ondelete="CASCADE"),
        nullable=False,
        doc="Foreign key to the parent Scan record.",
    )
    category = Column(
        String(50),
        nullable=False,
        doc="Scanner category: xss | sqli | headers | ports | ssl | other.",
    )
    severity = Column(
        String(20),
        nullable=False,
        doc="Risk level: critical | high | medium | low | info.",
    )
    description = Column(
        Text,
        nullable=False,
        doc="Human-readable description of the finding.",
    )
    evidence = Column(
        Text,
        nullable=True,
        doc="Optional raw evidence snippet from the response.",
    )
    created_at = Column(
        DateTime,
        nullable=False,
        default=datetime.utcnow,
        doc="UTC timestamp when this finding was recorded.",
    )

    # ── Relationships ─────────────────────────────────────────────────────────
    scan: Mapped["Scan"] = relationship(
        "Scan",
        back_populates="findings",
        doc="Parent Scan session that produced this finding.",
    )

    # ── Helpers ───────────────────────────────────────────────────────────────

    def __repr__(self) -> str:
        return (
            f"<Finding id={self.id!r} scan_id={self.scan_id!r} "
            f"category={self.category!r} severity={self.severity!r}>"
        )

    @property
    def is_critical(self) -> bool:
        """Return ``True`` if this finding has ``severity == "critical"``."""
        return self.severity == "critical"

    @property
    def is_actionable(self) -> bool:
        """Return ``True`` if the finding requires immediate attention.

        Currently returns ``True`` for ``critical`` and ``high`` severity.
        """
        return self.severity in ("critical", "high")
