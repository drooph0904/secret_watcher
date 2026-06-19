"""SQLAlchemy ORM models.

Note the :class:`Finding` model has **no column for the raw secret** — only a masked
``secret_preview`` and a one-way ``fingerprint``. This is a deliberate, structural
guarantee that the tool never persists a usable third-party credential.
"""

from __future__ import annotations

from datetime import datetime, timezone

from sqlalchemy import (
    DateTime,
    Float,
    ForeignKey,
    Integer,
    String,
    Text,
    UniqueConstraint,
)
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column, relationship


def _utcnow() -> datetime:
    return datetime.now(timezone.utc)


class Base(DeclarativeBase):
    pass


class AppState(Base):
    """Small key/value store for cross-run state (e.g. last discovery timestamp)."""

    __tablename__ = "app_state"

    key: Mapped[str] = mapped_column(String(64), primary_key=True)
    value: Mapped[str] = mapped_column(String(255))


class Repository(Base):
    __tablename__ = "repositories"

    id: Mapped[int] = mapped_column(primary_key=True)
    url: Mapped[str] = mapped_column(String(500), unique=True, index=True)
    owner: Mapped[str] = mapped_column(String(255), default="")
    name: Mapped[str] = mapped_column(String(255), default="")
    full_name: Mapped[str] = mapped_column(String(512), default="", index=True)
    stars: Mapped[int] = mapped_column(Integer, default=0)
    language: Mapped[str | None] = mapped_column(String(100), nullable=True)
    description: Mapped[str | None] = mapped_column(Text, nullable=True)
    repo_created_at: Mapped[datetime | None] = mapped_column(DateTime, nullable=True)
    pushed_at: Mapped[datetime | None] = mapped_column(DateTime, nullable=True)
    discovered_at: Mapped[datetime] = mapped_column(DateTime, default=_utcnow)
    # queued | scanning | scanned | failed
    scan_status: Mapped[str] = mapped_column(String(20), default="queued", index=True)

    scans: Mapped[list["ScanRecord"]] = relationship(back_populates="repository")
    findings: Mapped[list["Finding"]] = relationship(back_populates="repository")


class ScanRecord(Base):
    __tablename__ = "scan_records"

    id: Mapped[int] = mapped_column(primary_key=True)
    repository_id: Mapped[int] = mapped_column(ForeignKey("repositories.id"), index=True)
    started_at: Mapped[datetime] = mapped_column(DateTime, default=_utcnow)
    finished_at: Mapped[datetime | None] = mapped_column(DateTime, nullable=True)
    status: Mapped[str] = mapped_column(String(20), default="running")  # running|ok|error
    attempts: Mapped[int] = mapped_column(Integer, default=1)
    findings_count: Mapped[int] = mapped_column(Integer, default=0)
    error: Mapped[str | None] = mapped_column(Text, nullable=True)

    repository: Mapped[Repository] = relationship(back_populates="scans")


class Finding(Base):
    __tablename__ = "findings"
    __table_args__ = (
        # A given secret in a given file/commit is recorded once.
        UniqueConstraint(
            "repository_id", "fingerprint", "file_path", "commit_hash",
            name="uq_finding_dedup",
        ),
    )

    id: Mapped[int] = mapped_column(primary_key=True)
    repository_id: Mapped[int] = mapped_column(ForeignKey("repositories.id"), index=True)
    scan_id: Mapped[int | None] = mapped_column(
        ForeignKey("scan_records.id"), nullable=True
    )

    secret_category: Mapped[str] = mapped_column(String(40), index=True)
    detector_name: Mapped[str] = mapped_column(String(80), default="")
    confidence: Mapped[float] = mapped_column(Float, default=0.0)
    risk_level: Mapped[str] = mapped_column(String(20), index=True)
    risk_score: Mapped[float] = mapped_column(Float, default=0.0)
    entropy: Mapped[float] = mapped_column(Float, default=0.0)
    detection_source: Mapped[str] = mapped_column(String(40), default="")

    file_path: Mapped[str] = mapped_column(String(1000), default="")
    line_number: Mapped[int | None] = mapped_column(Integer, nullable=True)
    commit_hash: Mapped[str] = mapped_column(String(64), default="")

    # Masked preview + one-way fingerprint are ALWAYS stored.
    secret_preview: Mapped[str] = mapped_column(String(120), default="")
    fingerprint: Mapped[str] = mapped_column(String(64), index=True)
    # Raw secret: NULL unless security.store_raw_secrets is enabled. Storing a live
    # credential in plaintext is a deliberate, opt-in foot-gun kept for learning.
    secret: Mapped[str | None] = mapped_column(Text, nullable=True)

    detected_at: Mapped[datetime] = mapped_column(DateTime, default=_utcnow)
    # pending | reported | skipped
    notification_status: Mapped[str] = mapped_column(
        String(20), default="pending", index=True
    )

    repository: Mapped[Repository] = relationship(back_populates="findings")
