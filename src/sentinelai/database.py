import asyncio
from collections.abc import AsyncGenerator
import logging
import time
from typing import Any

from sqlalchemy import event, text
from sqlalchemy.ext.asyncio import (
    AsyncEngine,
    AsyncSession,
    async_sessionmaker,
    create_async_engine,
)
from sqlalchemy.orm import DeclarativeBase

from sentinelai.config import get_settings

logger = logging.getLogger("sentinelai.database")


class Base(DeclarativeBase):
    """Declarative base for all SentinelAI persistent ORM models."""


_engine: AsyncEngine | None = None
_session_factory: async_sessionmaker[AsyncSession] | None = None
_shutting_down: bool = False


def _configure_sqlite_pragmas(sync_engine: Any, is_file_db: bool) -> None:
    @event.listens_for(sync_engine, "connect")
    def _on_connect(dbapi_conn: Any, _connection_record: Any) -> None:
        cursor = dbapi_conn.cursor()
        cursor.execute("PRAGMA foreign_keys=ON")
        if is_file_db:
            cursor.execute("PRAGMA journal_mode=WAL")
            cursor.execute("PRAGMA busy_timeout=5000")
        cursor.close()


def get_engine() -> AsyncEngine:
    """Get or create singleton async database engine."""
    global _engine, _session_factory, _shutting_down
    _shutting_down = False
    if _engine is None:
        settings = get_settings()
        is_sqlite = settings.database_url.startswith("sqlite")

        engine_kwargs: dict[str, Any] = {
            "echo": False,
        }

        if not is_sqlite:
            engine_kwargs.update(
                {
                    "pool_size": settings.db_pool_size,
                    "max_overflow": settings.db_max_overflow,
                    "pool_pre_ping": True,
                    "pool_recycle": 1800,
                }
            )

        _engine = create_async_engine(settings.database_url, **engine_kwargs)
        if is_sqlite:
            is_file_db = ":memory:" not in settings.database_url
            _configure_sqlite_pragmas(_engine.sync_engine, is_file_db=is_file_db)

        _session_factory = async_sessionmaker(
            bind=_engine,
            class_=AsyncSession,
            expire_on_commit=False,
        )
    return _engine


def get_session_factory() -> async_sessionmaker[AsyncSession]:
    """Get or create sessionmaker."""
    if _session_factory is None:
        get_engine()
    assert _session_factory is not None
    return _session_factory


async def get_db() -> AsyncGenerator[AsyncSession, None]:
    """Dependency for providing an async database session per request."""
    factory = get_session_factory()
    async with factory() as session:
        try:
            yield session
            await session.commit()
        except Exception:
            await session.rollback()
            raise


async def check_db_health(timeout_seconds: float | None = None) -> dict[str, Any]:
    """Lightweight health check probe for database connectivity (never leaks raw internals)."""
    if _shutting_down:
        return {"status": "unavailable", "latency_ms": 0.0, "detail": "Service shutting down."}

    settings = get_settings()
    timeout = timeout_seconds or settings.db_timeout_seconds
    engine = get_engine()

    start_time = time.monotonic()
    try:
        async with asyncio.timeout(timeout):
            async with engine.connect() as conn:
                await conn.execute(text("SELECT 1"))
        latency_ms = round((time.monotonic() - start_time) * 1000, 2)
        return {
            "status": "connected",
            "latency_ms": latency_ms,
        }
    except Exception as exc:
        latency_ms = round((time.monotonic() - start_time) * 1000, 2)
        logger.warning("Database health check failed: %s", type(exc).__name__)
        return {
            "status": "unavailable",
            "latency_ms": latency_ms,
            "detail": "Database unavailable.",
        }


async def close_db_engine() -> None:
    """Dispose database engine connections gracefully."""
    global _engine, _session_factory, _shutting_down
    _shutting_down = True
    if _engine is not None:
        await _engine.dispose()
        _engine = None
        _session_factory = None
        logger.info("Database engine connections closed.")
