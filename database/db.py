"""
WebGuard Scanner - Database Engine & Session Manager
=====================================================
This module is the single source of truth for SQLAlchemy engine creation,
the declarative ``Base`` class, and the session lifecycle helpers used
throughout the application.

Design decisions:
    - The engine URL is resolved at **import time** from the ``DATABASE_URL``
      environment variable (default: ``sqlite:///webguard.db``).  Tests may
      override this by passing an explicit engine or by using the
      :func:`make_engine` factory directly.
    - :func:`init_db` is idempotent — calling it multiple times is safe because
      ``create_all`` skips tables that already exist.
    - :func:`get_session` is a context-manager that commits on success and
      rolls back automatically on any exception, then closes the session.

Usage::

    from database.db import init_db, get_session

    # Create all tables once at startup
    init_db()

    # Use a session in a context manager
    with get_session() as session:
        session.add(my_record)
        # commit happens automatically on exit

Public symbols:
    Base         – SQLAlchemy declarative base (import in models.py).
    engine       – Default SQLAlchemy engine (backed by DATABASE_URL).
    SessionLocal – Default session factory bound to ``engine``.
    init_db()    – Creates all registered tables.
    get_session()– Context-manager yielding a transactional ``Session``.
    make_engine()– Factory for creating a custom engine (used by tests).
"""

from __future__ import annotations

import logging
import os
from contextlib import contextmanager
from typing import Generator, Optional

from sqlalchemy import Engine, create_engine, event, text
from sqlalchemy.orm import DeclarativeBase, Session, sessionmaker

# ── Module logger ─────────────────────────────────────────────────────────────
logger = logging.getLogger(__name__)

# ── Database URL ──────────────────────────────────────────────────────────────
DATABASE_URL: str = os.getenv("DATABASE_URL", "sqlite:///webguard.db")


# ── Declarative Base ──────────────────────────────────────────────────────────

class Base(DeclarativeBase):
    """SQLAlchemy declarative base shared by all ORM models.

    All model classes in :mod:`database.models` must inherit from this class
    so that :func:`init_db` can discover and create their tables.
    """


# ── Engine factory ────────────────────────────────────────────────────────────

def make_engine(url: str = DATABASE_URL, echo: bool = False) -> Engine:
    """Create and return a new SQLAlchemy :class:`~sqlalchemy.engine.Engine`.

    Enables SQLite foreign-key enforcement via a ``PRAGMA`` connection event
    when the URL targets SQLite (the default).

    Args:
        url: SQLAlchemy database URL. Defaults to :data:`DATABASE_URL`.
        echo: When ``True``, SQLAlchemy logs every SQL statement.
            Useful for debugging. Defaults to ``False``.

    Returns:
        A configured :class:`~sqlalchemy.engine.Engine` instance.

    Example::

        # SQLite in-memory engine for tests
        engine = make_engine("sqlite:///:memory:")
    """
    connect_args: dict = {}

    # SQLite requires same_thread=False when used from multiple threads
    if url.startswith("sqlite"):
        connect_args = {"check_same_thread": False}

    eng = create_engine(url, echo=echo, future=True, connect_args=connect_args)

    # Enable foreign key constraints for SQLite (disabled by default)
    if url.startswith("sqlite"):
        @event.listens_for(eng, "connect")
        def _set_sqlite_pragma(connection, _record):
            connection.execute("PRAGMA foreign_keys=ON")
            logger.debug("SQLite PRAGMA foreign_keys=ON applied")

    logger.debug("Engine created | url=%s", url)
    return eng


# ── Default engine & session factory ─────────────────────────────────────────
engine: Engine = make_engine(DATABASE_URL)

SessionLocal: sessionmaker = sessionmaker(
    bind=engine,
    autocommit=False,
    autoflush=False,
    expire_on_commit=False,
)


# ── Public API ────────────────────────────────────────────────────────────────

def init_db(custom_engine: Optional[Engine] = None) -> None:
    """Create all database tables defined in :mod:`database.models`.

    This function is **idempotent** — tables that already exist are not
    recreated or modified (``CREATE TABLE IF NOT EXISTS`` semantics).

    Should be called **once** at application startup before any queries.

    Args:
        custom_engine: An optional alternative :class:`~sqlalchemy.engine.Engine`
            to use instead of the default module-level ``engine``. Primarily
            used by tests to target an in-memory SQLite database.

    Example::

        # Production startup
        init_db()

        # Test setup with in-memory DB
        test_engine = make_engine("sqlite:///:memory:")
        init_db(custom_engine=test_engine)
    """
    # Import models to ensure all table metadata is registered with Base
    import database.models  # noqa: F401

    target_engine = custom_engine or engine
    Base.metadata.create_all(bind=target_engine)
    logger.info(
        "Database tables created/verified | engine=%s",
        target_engine.url,
    )


@contextmanager
def get_session(
    custom_engine: Optional[Engine] = None,
) -> Generator[Session, None, None]:
    """Yield a transactional :class:`~sqlalchemy.orm.Session` as a context manager.

    The session is automatically **committed** when the ``with`` block exits
    normally, **rolled back** if any exception is raised, and **closed** in
    both cases.

    Args:
        custom_engine: Optional alternative engine. When provided, a temporary
            session factory bound to this engine is used instead of
            :data:`SessionLocal`. Primarily used by tests.

    Yields:
        :class:`~sqlalchemy.orm.Session`: An active database session.

    Raises:
        Re-raises any exception that occurs inside the ``with`` block after
        rolling back the transaction.

    Example::

        with get_session() as session:
            scan = Scan(target_url="https://example.com", status="running")
            session.add(scan)
        # scan.id is now populated (expire_on_commit=False)
    """
    if custom_engine is not None:
        factory = sessionmaker(
            bind=custom_engine,
            autocommit=False,
            autoflush=False,
            expire_on_commit=False,
        )
    else:
        factory = SessionLocal

    session: Session = factory()
    logger.debug("Session opened")
    try:
        yield session
        session.commit()
        logger.debug("Session committed")
    except Exception:
        session.rollback()
        logger.debug("Session rolled back")
        raise
    finally:
        session.close()
        logger.debug("Session closed")
