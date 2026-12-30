"""Database engine and session factory with PostgreSQL and SQLite support."""

from __future__ import annotations

import logging
from collections.abc import Generator
from typing import Any

from fastapi import Request
from sqlalchemy import Engine, create_engine, event, text
from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.orm import Session, sessionmaker
from sqlalchemy.pool import StaticPool

from app.core.config import Settings, get_settings

logger = logging.getLogger("zoro_sentinel.database")


def _normalize_database_url(url: str) -> str:
    """Normalize Neon/Render postgres:// or postgresql:// URLs to SQLAlchemy psycopg v3."""
    if url.startswith("postgres://"):
        return "postgresql+psycopg://" + url[len("postgres://") :]
    if url.startswith("postgresql://"):
        return "postgresql+psycopg://" + url[len("postgresql://") :]
    return url


def build_engine(settings: Settings | None = None) -> Engine:
    """Create a SQLAlchemy engine configured for SQLite or PostgreSQL."""
    cfg = settings or get_settings()
    db_url = _normalize_database_url(cfg.database_url)
    url_lower = db_url.lower()
    engine_kwargs: dict[str, Any] = {
        "echo": cfg.sql_echo,
        "pool_pre_ping": True,
        "future": True,
    }

    if url_lower.startswith("sqlite"):
        engine_kwargs["connect_args"] = {"check_same_thread": False}
        if ":memory:" in url_lower:
            engine_kwargs["poolclass"] = StaticPool
    else:
        engine_kwargs["pool_size"] = 5
        engine_kwargs["max_overflow"] = 10

    new_engine = create_engine(db_url, **engine_kwargs)

    if url_lower.startswith("sqlite"):
        @event.listens_for(new_engine, "connect")
        def _enable_sqlite_foreign_keys(dbapi_conn: Any, _connection_record: Any) -> None:
            cursor = dbapi_conn.cursor()
            cursor.execute("PRAGMA foreign_keys=ON")
            cursor.close()

    return new_engine


engine: Engine = build_engine()
SessionLocal = sessionmaker(
    autocommit=False,
    autoflush=False,
    bind=engine,
    expire_on_commit=False,
)


def get_db(request: Request) -> Generator[Session, None, None]:
    """FastAPI dependency yielding a database session bound to the active app engine."""
    session_factory: sessionmaker[Session] = getattr(
        request.app.state, "session_factory", SessionLocal
    )
    db = session_factory()
    try:
        yield db
    finally:
        db.close()


def check_database_connection(target_engine: Engine | None = None) -> tuple[bool, str | None]:
    """Execute a lightweight connectivity check without exposing credentials."""
    active_engine = target_engine or engine
    try:
        with active_engine.connect() as connection:
            connection.execute(text("SELECT 1"))
        return True, None
    except SQLAlchemyError as exc:
        logger.error("Database connectivity check failed: %s", exc.__class__.__name__)
        return False, exc.__class__.__name__
