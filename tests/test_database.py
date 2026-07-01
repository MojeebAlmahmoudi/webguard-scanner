"""
WebGuard Scanner - Database Layer Test Suite
=============================================
Integration + unit tests for :mod:`database.db` and :mod:`database.models`
using a **SQLite in-memory database**. No external process, no files on disk.

Every test class that needs a database receives a fresh engine + tables via
the ``db_engine`` and ``session`` fixtures — full test isolation is guaranteed.

Test Groups:
    TestMakeEngine       – Engine factory and SQLite pragma
    TestInitDb           – init_db() creates tables, is idempotent
    TestGetSession       – Context-manager commit/rollback/close lifecycle
    TestScanModel        – Scan CRUD, defaults, constraints, helper methods
    TestFindingModel     – Finding CRUD, FK relationship, constraints
    TestRelationships    – ORM relationship traversal and cascade delete
    TestScanProperties   – duration_seconds, findings_count, findings_by_severity
    TestFindingProperties– is_critical, is_actionable

Run::

    pytest tests/test_database.py -v
    pytest tests/test_database.py -v --cov=database --cov-report=term-missing
"""

from __future__ import annotations

import time
from datetime import datetime, timedelta
from typing import Generator

import pytest
from sqlalchemy import inspect, text
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from database.db import Base, get_session, init_db, make_engine
from database.models import Finding, Scan


# ══════════════════════════════════════════════════════════════════════════════
# Fixtures
# ══════════════════════════════════════════════════════════════════════════════


@pytest.fixture()
def db_engine():
    """Provide a fresh SQLite in-memory engine with all tables created.

    Each test gets its own engine → full isolation, no shared state.
    """
    eng = make_engine("sqlite:///:memory:")
    init_db(custom_engine=eng)
    yield eng
    eng.dispose()


@pytest.fixture()
def session(db_engine) -> Generator[Session, None, None]:
    """Provide a bare Session bound to the in-memory engine.

    We intentionally **do NOT** use get_session() here so that tests can
    control commit/rollback themselves and inspect intermediate state.
    """
    from sqlalchemy.orm import sessionmaker
    factory = sessionmaker(
        bind=db_engine,
        autocommit=False,
        autoflush=False,
        expire_on_commit=False,
    )
    s = factory()
    yield s
    s.rollback()
    s.close()


# ── Helpers ───────────────────────────────────────────────────────────────────

def _make_scan(
    url: str = "https://example.com",
    status: str = "pending",
) -> Scan:
    return Scan(target_url=url, status=status)


def _make_finding(
    scan_id: int,
    category: str = "xss",
    severity: str = "high",
    description: str = "Test finding",
    evidence: str | None = "payload reflected",
) -> Finding:
    return Finding(
        scan_id=scan_id,
        category=category,
        severity=severity,
        description=description,
        evidence=evidence,
    )


# ══════════════════════════════════════════════════════════════════════════════
# 1. make_engine
# ══════════════════════════════════════════════════════════════════════════════


class TestMakeEngine:
    """Tests for the engine factory helper."""

    def test_returns_engine_for_sqlite_memory(self):
        eng = make_engine("sqlite:///:memory:")
        assert eng is not None
        eng.dispose()

    def test_can_connect(self):
        eng = make_engine("sqlite:///:memory:")
        with eng.connect() as conn:
            result = conn.execute(text("SELECT 1"))
            assert result.scalar() == 1
        eng.dispose()

    def test_default_url_is_sqlite_file(self):
        from database.db import DATABASE_URL
        assert "sqlite" in DATABASE_URL

    def test_different_engines_are_independent(self):
        eng1 = make_engine("sqlite:///:memory:")
        eng2 = make_engine("sqlite:///:memory:")
        assert eng1 is not eng2
        eng1.dispose()
        eng2.dispose()


# ══════════════════════════════════════════════════════════════════════════════
# 2. init_db
# ══════════════════════════════════════════════════════════════════════════════


class TestInitDb:
    """Tests for init_db() table creation."""

    def test_creates_scans_table(self):
        eng = make_engine("sqlite:///:memory:")
        init_db(custom_engine=eng)
        inspector = inspect(eng)
        assert "scans" in inspector.get_table_names()
        eng.dispose()

    def test_creates_findings_table(self):
        eng = make_engine("sqlite:///:memory:")
        init_db(custom_engine=eng)
        inspector = inspect(eng)
        assert "findings" in inspector.get_table_names()
        eng.dispose()

    def test_scans_columns_present(self):
        eng = make_engine("sqlite:///:memory:")
        init_db(custom_engine=eng)
        inspector = inspect(eng)
        col_names = [c["name"] for c in inspector.get_columns("scans")]
        for col in ("id", "target_url", "started_at", "finished_at", "status"):
            assert col in col_names, f"Missing column: {col}"
        eng.dispose()

    def test_findings_columns_present(self):
        eng = make_engine("sqlite:///:memory:")
        init_db(custom_engine=eng)
        inspector = inspect(eng)
        col_names = [c["name"] for c in inspector.get_columns("findings")]
        for col in ("id", "scan_id", "category", "severity", "description", "evidence", "created_at"):
            assert col in col_names, f"Missing column: {col}"
        eng.dispose()

    def test_idempotent_double_call(self):
        """Calling init_db twice must not raise an error."""
        eng = make_engine("sqlite:///:memory:")
        init_db(custom_engine=eng)
        init_db(custom_engine=eng)   # second call — must be safe
        inspector = inspect(eng)
        assert "scans" in inspector.get_table_names()
        eng.dispose()

    def test_findings_has_fk_to_scans(self):
        eng = make_engine("sqlite:///:memory:")
        init_db(custom_engine=eng)
        inspector = inspect(eng)
        fks = inspector.get_foreign_keys("findings")
        referred_tables = [fk["referred_table"] for fk in fks]
        assert "scans" in referred_tables
        eng.dispose()


# ══════════════════════════════════════════════════════════════════════════════
# 3. get_session
# ══════════════════════════════════════════════════════════════════════════════


class TestGetSession:
    """Tests for get_session() context-manager lifecycle."""

    def test_commit_on_success(self, db_engine):
        with get_session(custom_engine=db_engine) as sess:
            sess.add(_make_scan())

        # New session should see the committed record
        with get_session(custom_engine=db_engine) as sess:
            count = sess.query(Scan).count()
        assert count == 1

    def test_rollback_on_exception(self, db_engine):
        try:
            with get_session(custom_engine=db_engine) as sess:
                sess.add(_make_scan())
                raise RuntimeError("forced error")
        except RuntimeError:
            pass

        with get_session(custom_engine=db_engine) as sess:
            count = sess.query(Scan).count()
        assert count == 0

    def test_exception_is_reraised(self, db_engine):
        with pytest.raises(ValueError, match="oops"):
            with get_session(custom_engine=db_engine) as sess:
                raise ValueError("oops")

    def test_session_closed_after_success(self, db_engine):
        with get_session(custom_engine=db_engine) as sess:
            inner_sess = sess
        # After context exit, the session should not have an open transaction
        # In SQLAlchemy 2.0+, a closed session returns False for in_transaction()
        assert not inner_sess.in_transaction()

    def test_multiple_records_committed_atomically(self, db_engine):
        with get_session(custom_engine=db_engine) as sess:
            for url in ["https://a.com", "https://b.com", "https://c.com"]:
                sess.add(_make_scan(url=url))

        with get_session(custom_engine=db_engine) as sess:
            assert sess.query(Scan).count() == 3


# ══════════════════════════════════════════════════════════════════════════════
# 4. Scan model — CRUD & constraints
# ══════════════════════════════════════════════════════════════════════════════


class TestScanModel:
    """Tests for the Scan ORM model."""

    def test_insert_and_query(self, session):
        scan = _make_scan("https://example.com", "pending")
        session.add(scan)
        session.commit()

        result = session.query(Scan).filter_by(target_url="https://example.com").first()
        assert result is not None
        assert result.status == "pending"

    def test_primary_key_auto_increments(self, session):
        s1 = _make_scan("https://a.com")
        s2 = _make_scan("https://b.com")
        session.add_all([s1, s2])
        session.commit()
        assert s1.id != s2.id
        assert s2.id == s1.id + 1

    def test_started_at_defaults_to_now(self, session):
        before = datetime.utcnow()
        scan = _make_scan()
        session.add(scan)
        session.commit()
        after = datetime.utcnow()
        assert before <= scan.started_at <= after

    def test_finished_at_defaults_to_none(self, session):
        scan = _make_scan()
        session.add(scan)
        session.commit()
        assert scan.finished_at is None

    def test_status_default_is_pending(self, session):
        scan = Scan(target_url="https://example.com")
        session.add(scan)
        session.commit()
        assert scan.status == "pending"

    def test_update_status(self, session):
        scan = _make_scan()
        session.add(scan)
        session.commit()
        scan.status = "completed"
        session.commit()
        refreshed = session.get(Scan, scan.id)
        assert refreshed.status == "completed"

    def test_target_url_not_nullable(self, session):
        scan = Scan(target_url=None, status="pending")
        session.add(scan)
        with pytest.raises(Exception):
            session.commit()

    def test_delete_scan(self, session):
        scan = _make_scan()
        session.add(scan)
        session.commit()
        session.delete(scan)
        session.commit()
        assert session.query(Scan).count() == 0

    def test_repr_contains_id_and_url(self, session):
        scan = _make_scan("https://repr.test")
        session.add(scan)
        session.commit()
        r = repr(scan)
        assert "Scan" in r
        assert "repr.test" in r

    def test_multiple_scans_different_urls(self, session):
        urls = ["https://a.com", "https://b.com", "https://c.com"]
        for u in urls:
            session.add(_make_scan(u))
        session.commit()
        assert session.query(Scan).count() == 3


# ══════════════════════════════════════════════════════════════════════════════
# 5. Finding model — CRUD & constraints
# ══════════════════════════════════════════════════════════════════════════════


class TestFindingModel:
    """Tests for the Finding ORM model."""

    def _persisted_scan(self, session) -> Scan:
        scan = _make_scan()
        session.add(scan)
        session.commit()
        return scan

    def test_insert_and_query(self, session):
        scan = self._persisted_scan(session)
        f = _make_finding(scan.id, category="sqli", severity="critical")
        session.add(f)
        session.commit()

        result = session.query(Finding).filter_by(category="sqli").first()
        assert result is not None
        assert result.severity == "critical"

    def test_primary_key_auto_increments(self, session):
        scan = self._persisted_scan(session)
        f1 = _make_finding(scan.id)
        f2 = _make_finding(scan.id)
        session.add_all([f1, f2])
        session.commit()
        assert f2.id == f1.id + 1

    def test_created_at_defaults_to_now(self, session):
        scan = self._persisted_scan(session)
        before = datetime.utcnow()
        f = _make_finding(scan.id)
        session.add(f)
        session.commit()
        after = datetime.utcnow()
        assert before <= f.created_at <= after

    def test_evidence_nullable(self, session):
        scan = self._persisted_scan(session)
        f = Finding(
            scan_id=scan.id,
            category="headers",
            severity="low",
            description="Missing Referrer-Policy",
            evidence=None,
        )
        session.add(f)
        session.commit()
        assert f.evidence is None

    def test_scan_id_not_nullable(self, session):
        f = Finding(
            scan_id=None,
            category="xss",
            severity="high",
            description="Test",
        )
        session.add(f)
        with pytest.raises(Exception):
            session.commit()

    def test_repr_contains_category_and_severity(self, session):
        scan = self._persisted_scan(session)
        f = _make_finding(scan.id, category="ports", severity="medium")
        session.add(f)
        session.commit()
        r = repr(f)
        assert "Finding" in r
        assert "ports"  in r
        assert "medium" in r

    def test_all_categories_storable(self, session):
        scan = self._persisted_scan(session)
        for cat in ("xss", "sqli", "headers", "ports", "ssl", "other"):
            f = Finding(
                scan_id=scan.id, category=cat,
                severity="info", description=f"{cat} test",
            )
            session.add(f)
        session.commit()
        assert session.query(Finding).count() == 6

    def test_all_severities_storable(self, session):
        scan = self._persisted_scan(session)
        for sev in ("critical", "high", "medium", "low", "info"):
            f = Finding(
                scan_id=scan.id, category="xss",
                severity=sev, description=f"{sev} finding",
            )
            session.add(f)
        session.commit()
        assert session.query(Finding).filter_by(severity="critical").count() == 1


# ══════════════════════════════════════════════════════════════════════════════
# 6. ORM Relationships & Cascade
# ══════════════════════════════════════════════════════════════════════════════


class TestRelationships:
    """Tests for Scan ↔ Finding ORM relationship and cascade behaviour."""

    def test_scan_findings_relationship_populated(self, session):
        scan = _make_scan()
        session.add(scan)
        session.commit()

        for i in range(3):
            session.add(_make_finding(scan.id, description=f"Finding {i}"))
        session.commit()
        session.refresh(scan)

        assert len(scan.findings) == 3

    def test_finding_scan_backref(self, session):
        scan = _make_scan("https://backref.test")
        session.add(scan)
        session.commit()

        f = _make_finding(scan.id)
        session.add(f)
        session.commit()
        session.refresh(f)

        assert f.scan is not None
        assert f.scan.target_url == "https://backref.test"

    def test_cascade_delete_removes_findings(self, session):
        scan = _make_scan()
        session.add(scan)
        session.commit()

        for _ in range(4):
            session.add(_make_finding(scan.id))
        session.commit()

        assert session.query(Finding).count() == 4

        session.delete(scan)
        session.commit()

        assert session.query(Scan).count()   == 0
        assert session.query(Finding).count() == 0

    def test_multiple_scans_findings_isolated(self, session):
        scan1 = _make_scan("https://s1.com")
        scan2 = _make_scan("https://s2.com")
        session.add_all([scan1, scan2])
        session.commit()

        session.add(_make_finding(scan1.id, description="s1-finding-1"))
        session.add(_make_finding(scan1.id, description="s1-finding-2"))
        session.add(_make_finding(scan2.id, description="s2-finding-1"))
        session.commit()

        session.refresh(scan1)
        session.refresh(scan2)

        assert len(scan1.findings) == 2
        assert len(scan2.findings) == 1

    def test_orphan_finding_not_possible(self, session):
        """A Finding with a non-existent scan_id must fail at DB level."""
        f = Finding(
            scan_id=99999,   # no such Scan
            category="xss",
            severity="high",
            description="Orphan finding",
        )
        session.add(f)
        with pytest.raises(Exception):
            session.commit()


# ══════════════════════════════════════════════════════════════════════════════
# 7. Scan helper methods & properties
# ══════════════════════════════════════════════════════════════════════════════


class TestScanProperties:
    """Tests for Scan convenience properties and lifecycle helpers."""

    def test_mark_running_sets_status(self, session):
        scan = _make_scan()
        session.add(scan)
        session.commit()
        scan.mark_running()
        session.commit()
        assert scan.status == "running"

    def test_mark_completed_sets_status_and_finished_at(self, session):
        scan = _make_scan()
        session.add(scan)
        session.commit()
        before = datetime.utcnow()
        scan.mark_completed()
        session.commit()
        after = datetime.utcnow()
        assert scan.status == "completed"
        assert before <= scan.finished_at <= after

    def test_mark_failed_sets_status_and_finished_at(self, session):
        scan = _make_scan()
        session.add(scan)
        session.commit()
        scan.mark_failed()
        session.commit()
        assert scan.status == "failed"
        assert scan.finished_at is not None

    def test_duration_seconds_when_finished(self, session):
        scan = _make_scan()
        now = datetime.utcnow()
        scan.started_at  = now
        scan.finished_at = now + timedelta(seconds=42)
        session.add(scan)
        session.commit()
        assert scan.duration_seconds == pytest.approx(42.0, abs=0.1)

    def test_duration_seconds_none_when_not_finished(self, session):
        scan = _make_scan()
        session.add(scan)
        session.commit()
        assert scan.duration_seconds is None

    def test_findings_count_zero_for_new_scan(self, session):
        scan = _make_scan()
        session.add(scan)
        session.commit()
        session.refresh(scan)
        assert scan.findings_count == 0

    def test_findings_count_reflects_actual_count(self, session):
        scan = _make_scan()
        session.add(scan)
        session.commit()
        for _ in range(5):
            session.add(_make_finding(scan.id))
        session.commit()
        session.refresh(scan)
        assert scan.findings_count == 5

    def test_findings_by_severity_filters_correctly(self, session):
        scan = _make_scan()
        session.add(scan)
        session.commit()

        session.add(_make_finding(scan.id, severity="critical"))
        session.add(_make_finding(scan.id, severity="critical"))
        session.add(_make_finding(scan.id, severity="high"))
        session.add(_make_finding(scan.id, severity="info"))
        session.commit()
        session.refresh(scan)

        assert len(scan.findings_by_severity("critical")) == 2
        assert len(scan.findings_by_severity("high"))     == 1
        assert len(scan.findings_by_severity("info"))     == 1
        assert len(scan.findings_by_severity("medium"))   == 0


# ══════════════════════════════════════════════════════════════════════════════
# 8. Finding helper properties
# ══════════════════════════════════════════════════════════════════════════════


class TestFindingProperties:
    """Tests for Finding convenience properties."""

    def _scan(self, session) -> Scan:
        scan = _make_scan()
        session.add(scan)
        session.commit()
        return scan

    def test_is_critical_true_for_critical(self, session):
        scan = self._scan(session)
        f = _make_finding(scan.id, severity="critical")
        session.add(f)
        session.commit()
        assert f.is_critical is True

    def test_is_critical_false_for_high(self, session):
        scan = self._scan(session)
        f = _make_finding(scan.id, severity="high")
        session.add(f)
        session.commit()
        assert f.is_critical is False

    def test_is_actionable_true_for_critical(self, session):
        scan = self._scan(session)
        f = _make_finding(scan.id, severity="critical")
        session.add(f)
        session.commit()
        assert f.is_actionable is True

    def test_is_actionable_true_for_high(self, session):
        scan = self._scan(session)
        f = _make_finding(scan.id, severity="high")
        session.add(f)
        session.commit()
        assert f.is_actionable is True

    def test_is_actionable_false_for_medium(self, session):
        scan = self._scan(session)
        f = _make_finding(scan.id, severity="medium")
        session.add(f)
        session.commit()
        assert f.is_actionable is False

    def test_is_actionable_false_for_info(self, session):
        scan = self._scan(session)
        f = _make_finding(scan.id, severity="info")
        session.add(f)
        session.commit()
        assert f.is_actionable is False
