"""Discovery orchestration.

Runs the configured search queries concurrently against a :class:`RepoSource`,
de-duplicates results, and (optionally) adds new public repositories to the scan
queue in the database.
"""

from __future__ import annotations

import asyncio
import logging
from datetime import datetime

from sqlalchemy.orm import Session

from ..config.settings import DiscoverySettings
from ..database import repository as repo_db
from .github_client import RepoSource, build_queries
from .models import RepoMeta

logger = logging.getLogger(__name__)


async def discover(
    source: RepoSource,
    settings: DiscoverySettings,
    since: datetime | None = None,
) -> list[RepoMeta]:
    """Run all keyword queries concurrently and return de-duplicated repos.

    ``since`` (the last discovery timestamp) drives incremental mode when enabled.
    """
    queries = build_queries(settings, since=since)
    logger.info("Running %d discovery queries", len(queries))

    tasks = [source.search(q, settings) for q in queries]
    results = await asyncio.gather(*tasks, return_exceptions=True)

    seen: set[str] = set()
    repos: list[RepoMeta] = []
    for result in results:
        if isinstance(result, Exception):
            logger.error("Discovery query failed: %s", result)
            continue
        for repo in result:
            if repo.url and repo.url not in seen:
                seen.add(repo.url)
                repos.append(repo)
    logger.info("Discovered %d unique repositories", len(repos))
    return repos


def queue_repositories(session: Session, repos: list[RepoMeta]) -> int:
    """Persist newly discovered repos to the queue. Returns the count added."""
    added = 0
    for repo in repos:
        if repo_db.repository_exists(session, repo.url):
            continue
        repo_db.upsert_repository(
            session,
            url=repo.url,
            owner=repo.owner,
            name=repo.name,
            full_name=repo.full_name,
            stars=repo.stars,
            language=repo.language,
            description=repo.description,
            repo_created_at=repo.created_at,
            pushed_at=repo.pushed_at,
            scan_status="queued",
        )
        added += 1
    logger.info("Queued %d new repositories", added)
    return added
