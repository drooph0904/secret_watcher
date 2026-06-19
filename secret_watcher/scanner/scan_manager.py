"""Scan orchestration: queue → TruffleHog → parse → score → store.

Handles concurrency (bounded by a semaphore), per-repo retries with backoff, scan
history, and tracking of already-scanned repositories. All secret values are reduced
to a masked preview + fingerprint before anything is written to the database.
"""

from __future__ import annotations

import asyncio
import logging
from dataclasses import dataclass
from datetime import datetime, timezone

from sqlalchemy.orm import Session

from ..config.settings import Settings
from ..database import repository as repo_db
from ..database.models import Repository
from ..parser.trufflehog_parser import parse_output
from ..security import fingerprint, mask_secret
from ..validators.scoring import ScoreContext, score_finding
from .runner import Scanner

logger = logging.getLogger(__name__)


@dataclass(slots=True)
class ScanSummary:
    scanned: int = 0
    failed: int = 0
    findings: int = 0
    skipped_low_confidence: int = 0


def _commit_age_days(repo: Repository) -> int | None:
    ref = repo.pushed_at or repo.repo_created_at
    if ref is None:
        return None
    if ref.tzinfo is None:
        ref = ref.replace(tzinfo=timezone.utc)
    return max(0, (datetime.now(timezone.utc) - ref).days)


def _process_findings(
    session: Session,
    repo: Repository,
    scan_id: int,
    output: str,
    settings: Settings,
    summary: ScanSummary,
) -> None:
    raw_findings = parse_output(output)
    age = _commit_age_days(repo)

    for raw in raw_findings:
        fp = fingerprint(raw.raw_secret)
        seen_before = repo_db.fingerprint_seen(session, fp)
        context = ScoreContext(
            repo_stars=repo.stars,
            commit_age_days=age,
            seen_before=seen_before,
        )
        scored = score_finding(raw, context, settings.scoring, settings.entropy)

        if scored.confidence < settings.scoring.min_confidence:
            summary.skipped_low_confidence += 1
            logger.debug(
                "Dropping low-confidence finding (%.2f) in %s",
                scored.confidence,
                raw.file_path,
            )
            continue

        saved = repo_db.save_finding(
            session,
            repository_id=repo.id,
            scan_id=scan_id,
            secret_category=scored.category,
            detector_name=raw.detector_name,
            confidence=scored.confidence,
            risk_level=scored.risk_level,
            risk_score=scored.risk_score,
            entropy=scored.entropy,
            detection_source=scored.detection_source,
            file_path=raw.file_path,
            line_number=raw.line_number,
            commit_hash=raw.commit_hash,
            secret_preview=mask_secret(raw.raw_secret),
            fingerprint=fp,
            # Gated: the raw value is only persisted when explicitly enabled.
            secret_raw=(
                raw.raw_secret if settings.security.store_raw_secrets else None
            ),
        )
        if saved is not None:
            summary.findings += 1


async def _scan_one(
    session: Session,
    repo: Repository,
    scanner: Scanner,
    settings: Settings,
    summary: ScanSummary,
    semaphore: asyncio.Semaphore,
) -> None:
    async with semaphore:
        attempts = 0
        result = None
        while attempts <= settings.scanner.max_retries:
            attempts += 1
            record = repo_db.start_scan(session, repo, attempts=attempts)
            result = await scanner.scan(repo.url)
            if result.success:
                try:
                    _process_findings(
                        session, repo, record.id, result.output, settings, summary
                    )
                    count = sum(
                        1 for _ in parse_output(result.output)
                    )
                    repo_db.finish_scan(
                        session, record, status="ok", findings_count=count
                    )
                    # Track the most recently processed repo so a later run has a
                    # visible "resume from here" marker.
                    repo_db.set_last_scanned(session, repo.url)
                    summary.scanned += 1
                except Exception as exc:  # noqa: BLE001 - record and continue queue
                    logger.exception("Error processing findings for %s", repo.url)
                    repo_db.finish_scan(session, record, status="error", error=str(exc))
                    summary.failed += 1
                return

            logger.warning(
                "Scan attempt %d/%d failed for %s: %s",
                attempts,
                settings.scanner.max_retries + 1,
                repo.url,
                result.error,
            )
            repo_db.finish_scan(session, record, status="error", error=result.error)
            if attempts <= settings.scanner.max_retries:
                await asyncio.sleep(settings.scanner.retry_backoff_seconds)

        summary.failed += 1


async def scan_queue(
    session: Session,
    scanner: Scanner,
    settings: Settings,
    limit: int = 50,
) -> ScanSummary:
    """Scan up to ``limit`` queued repositories concurrently."""
    repos = repo_db.get_queue(session, limit=limit)
    if not repos:
        logger.info("Scan queue is empty.")
        return ScanSummary()

    summary = ScanSummary()
    semaphore = asyncio.Semaphore(settings.scanner.max_concurrent_scans)
    await asyncio.gather(
        *(
            _scan_one(session, repo, scanner, settings, summary, semaphore)
            for repo in repos
        )
    )
    logger.info(
        "Scan complete: %d scanned, %d failed, %d findings",
        summary.scanned,
        summary.failed,
        summary.findings,
    )
    return summary
