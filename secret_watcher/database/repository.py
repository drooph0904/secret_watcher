"""Data-access helpers — the only module that issues queries against the ORM.

Keeping persistence logic here means the pipeline stages depend on a small, well
defined surface rather than on SQLAlchemy internals.
"""

from __future__ import annotations

from datetime import datetime, timezone

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from .models import AppState, Finding, Repository, ScanRecord

_LAST_DISCOVERY_KEY = "last_discovery_at"
_LAST_SCANNED_KEY = "last_scanned_repo"


# --------------------------------------------------------------------------- state
def get_state(session: Session, key: str) -> str | None:
    row = session.get(AppState, key)
    return row.value if row else None


def set_state(session: Session, key: str, value: str) -> None:
    row = session.get(AppState, key)
    if row is None:
        session.add(AppState(key=key, value=value))
    else:
        row.value = value
    session.commit()


def get_last_discovery(session: Session) -> datetime | None:
    raw = get_state(session, _LAST_DISCOVERY_KEY)
    if not raw:
        return None
    try:
        return datetime.fromisoformat(raw)
    except ValueError:
        return None


def set_last_discovery(session: Session, when: datetime) -> None:
    set_state(session, _LAST_DISCOVERY_KEY, when.isoformat())


def set_last_scanned(session: Session, repo_url: str) -> None:
    """Record the most recently processed repository (for resume visibility)."""
    set_state(session, _LAST_SCANNED_KEY, repo_url)


def get_last_scanned(session: Session) -> str | None:
    return get_state(session, _LAST_SCANNED_KEY)


# --------------------------------------------------------------------------- repos
def upsert_repository(session: Session, *, url: str, **fields) -> Repository:
    """Insert a repository or update its metadata if already known."""
    repo = session.scalar(select(Repository).where(Repository.url == url))
    if repo is None:
        repo = Repository(url=url, **fields)
        session.add(repo)
    else:
        for key, value in fields.items():
            if value is not None:
                setattr(repo, key, value)
    session.commit()
    return repo


def repository_exists(session: Session, url: str) -> bool:
    return session.scalar(select(Repository.id).where(Repository.url == url)) is not None


def get_queue(session: Session, limit: int = 50) -> list[Repository]:
    return list(
        session.scalars(
            select(Repository)
            .where(Repository.scan_status == "queued")
            .order_by(Repository.discovered_at)
            .limit(limit)
        )
    )


def set_scan_status(session: Session, repo: Repository, status: str) -> None:
    repo.scan_status = status
    session.commit()


# --------------------------------------------------------------------------- scans
def start_scan(session: Session, repo: Repository, attempts: int = 1) -> ScanRecord:
    record = ScanRecord(repository_id=repo.id, status="running", attempts=attempts)
    session.add(record)
    repo.scan_status = "scanning"
    session.commit()
    return record


def finish_scan(
    session: Session,
    record: ScanRecord,
    *,
    status: str,
    findings_count: int = 0,
    error: str | None = None,
) -> None:
    record.finished_at = datetime.now(timezone.utc)
    record.status = status
    record.findings_count = findings_count
    record.error = error
    repo = session.get(Repository, record.repository_id)
    if repo is not None:
        repo.scan_status = "scanned" if status == "ok" else "failed"
    session.commit()


# ------------------------------------------------------------------------ findings
def fingerprint_seen(session: Session, fingerprint: str) -> bool:
    """Has this exact secret been recorded before (anywhere)? Exposure history."""
    return (
        session.scalar(
            select(Finding.id).where(Finding.fingerprint == fingerprint).limit(1)
        )
        is not None
    )


def save_finding(
    session: Session,
    *,
    repository_id: int,
    scan_id: int | None,
    secret_category: str,
    detector_name: str,
    confidence: float,
    risk_level: str,
    risk_score: float,
    entropy: float,
    detection_source: str,
    file_path: str,
    line_number: int | None,
    commit_hash: str,
    secret_preview: str,
    fingerprint: str,
    secret_raw: str | None = None,
) -> Finding | None:
    """Persist a finding, skipping exact duplicates. Returns None if a duplicate.

    ``secret_raw`` is the unmasked value and defaults to None. It is only ever passed
    (by the scan manager) when ``security.store_raw_secrets`` is enabled; otherwise the
    ``secret`` column stays NULL.
    """
    existing = session.scalar(
        select(Finding).where(
            Finding.repository_id == repository_id,
            Finding.fingerprint == fingerprint,
            Finding.file_path == file_path,
            Finding.commit_hash == commit_hash,
        )
    )
    if existing is not None:
        return None

    finding = Finding(
        repository_id=repository_id,
        scan_id=scan_id,
        secret_category=secret_category,
        detector_name=detector_name,
        confidence=confidence,
        risk_level=risk_level,
        risk_score=risk_score,
        entropy=entropy,
        detection_source=detection_source,
        file_path=file_path,
        line_number=line_number,
        commit_hash=commit_hash,
        secret_preview=secret_preview,
        fingerprint=fingerprint,
        secret=secret_raw,
    )
    session.add(finding)
    session.commit()
    return finding


def pending_findings(session: Session, limit: int | None = None) -> list[Finding]:
    stmt = (
        select(Finding)
        .where(Finding.notification_status == "pending")
        .order_by(Finding.risk_score.desc())
    )
    if limit:
        stmt = stmt.limit(limit)
    return list(session.scalars(stmt))


def set_notification_status(session: Session, finding: Finding, status: str) -> None:
    finding.notification_status = status
    session.commit()


def all_findings(session: Session) -> list[Finding]:
    return list(session.scalars(select(Finding).order_by(Finding.detected_at)))


def recent_findings(session: Session, limit: int = 10) -> list[Finding]:
    return list(
        session.scalars(
            select(Finding).order_by(Finding.detected_at.desc()).limit(limit)
        )
    )


# --------------------------------------------------------------------------- stats
def stats(session: Session) -> dict:
    """Aggregate counts used by the dashboard and the ``stats`` command."""
    total_repos = session.scalar(select(func.count(Repository.id))) or 0
    queued = (
        session.scalar(
            select(func.count(Repository.id)).where(Repository.scan_status == "queued")
        )
        or 0
    )
    scanned = (
        session.scalar(
            select(func.count(Repository.id)).where(Repository.scan_status == "scanned")
        )
        or 0
    )
    total_findings = session.scalar(select(func.count(Finding.id))) or 0

    by_category = dict(
        session.execute(
            select(Finding.secret_category, func.count(Finding.id)).group_by(
                Finding.secret_category
            )
        ).all()
    )
    by_severity = dict(
        session.execute(
            select(Finding.risk_level, func.count(Finding.id)).group_by(
                Finding.risk_level
            )
        ).all()
    )
    by_notification = dict(
        session.execute(
            select(Finding.notification_status, func.count(Finding.id)).group_by(
                Finding.notification_status
            )
        ).all()
    )

    return {
        "total_repositories": total_repos,
        "queued": queued,
        "scanned": scanned,
        "total_findings": total_findings,
        "by_category": by_category,
        "by_severity": by_severity,
        "by_notification": by_notification,
    }
