"""
db.py — Database engine, session factories, and initialisation helpers.

Provides both *sync* helpers (used by the sniffer / detection thread) and
*async* helpers (used by the FastAPI endpoints).
"""

import os

from sqlalchemy import create_engine
from sqlalchemy.ext.asyncio import AsyncSession, create_async_engine
from sqlalchemy.orm import Session, sessionmaker

from config.settings import DATABASE_PATH, DATABASE_URL, SYNC_DATABASE_URL
from database.models import Base

# ---------------------------------------------------------------------------
# Async engine & session (FastAPI)
# ---------------------------------------------------------------------------
async_engine = create_async_engine(DATABASE_URL, echo=False)

AsyncSessionLocal = sessionmaker(
    bind=async_engine,
    class_=AsyncSession,
    expire_on_commit=False,
)


async def get_async_session() -> AsyncSession:  # type: ignore[misc]
    """FastAPI dependency — yields an async DB session."""
    async with AsyncSessionLocal() as session:
        yield session


async def init_async_db() -> None:
    """Create all tables (async version — called on FastAPI startup)."""
    os.makedirs(os.path.dirname(DATABASE_PATH), exist_ok=True)
    async with async_engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)


# ---------------------------------------------------------------------------
# Sync engine & session (sniffer thread)
# ---------------------------------------------------------------------------
sync_engine = create_engine(SYNC_DATABASE_URL, echo=False)

SyncSessionLocal = sessionmaker(bind=sync_engine, expire_on_commit=False)


def get_sync_session() -> Session:
    """Return a plain synchronous session for background threads."""
    return SyncSessionLocal()


def init_sync_db() -> None:
    """Create all tables (sync version)."""
    os.makedirs(os.path.dirname(DATABASE_PATH), exist_ok=True)
    Base.metadata.create_all(sync_engine)
