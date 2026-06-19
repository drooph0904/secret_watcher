"""Database engine and session management."""

from __future__ import annotations

from pathlib import Path

from sqlalchemy import Engine, create_engine, inspect, text
from sqlalchemy.orm import Session, sessionmaker

from .models import Base


def _ensure_sqlite_dir(url: str) -> None:
    """Create the parent directory for a file-based SQLite database."""
    prefix = "sqlite:///"
    if url.startswith(prefix):
        db_path = Path(url[len(prefix):])
        if db_path.parent and str(db_path.parent) not in ("", "."):
            db_path.parent.mkdir(parents=True, exist_ok=True)


def create_db_engine(url: str = "sqlite:///data/secretwatch.db") -> Engine:
    _ensure_sqlite_dir(url)
    connect_args = {"check_same_thread": False} if url.startswith("sqlite") else {}
    return create_engine(url, future=True, connect_args=connect_args)


def init_db(engine: Engine) -> None:
    """Create all tables if they do not yet exist, and run light migrations."""
    Base.metadata.create_all(engine)
    _migrate(engine)


def _migrate(engine: Engine) -> None:
    """Add columns introduced after a database was first created.

    SQLAlchemy's create_all does not ALTER existing tables, so a database created
    before the raw-secret column existed would be missing it. This adds it in place
    rather than forcing the user to delete their database.
    """
    inspector = inspect(engine)
    if "findings" not in inspector.get_table_names():
        return
    columns = {col["name"] for col in inspector.get_columns("findings")}
    if "secret" not in columns:
        with engine.begin() as conn:
            conn.execute(text("ALTER TABLE findings ADD COLUMN secret TEXT"))


def make_session_factory(engine: Engine) -> sessionmaker[Session]:
    return sessionmaker(bind=engine, expire_on_commit=False, class_=Session)
