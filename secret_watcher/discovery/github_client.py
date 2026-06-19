"""GitHub repository discovery via the Search API.

Only *public* repositories are ever requested. The client handles pagination and
respects GitHub's rate limits by inspecting the ``X-RateLimit-Remaining`` /
``Retry-After`` headers and backing off politely. Discovery is read-only metadata
collection; no repository content is fetched here.
"""

from __future__ import annotations

import asyncio
import logging
from datetime import datetime, timezone
from typing import Protocol

import httpx

from ..config.settings import DiscoverySettings
from .models import RepoMeta

logger = logging.getLogger(__name__)

_API = "https://api.github.com/search/repositories"


class RepoSource(Protocol):
    """Interface implemented by both the real client and the test mock."""

    async def search(self, query: str, settings: DiscoverySettings) -> list[RepoMeta]:
        ...


def _parse_dt(value: str | None) -> datetime | None:
    if not value:
        return None
    try:
        return datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        return None


def _to_meta(item: dict) -> RepoMeta:
    owner = (item.get("owner") or {}).get("login", "")
    return RepoMeta(
        url=item.get("html_url", ""),
        full_name=item.get("full_name", ""),
        owner=owner,
        name=item.get("name", ""),
        stars=int(item.get("stargazers_count", 0) or 0),
        language=item.get("language"),
        description=item.get("description"),
        created_at=_parse_dt(item.get("created_at")),
        pushed_at=_parse_dt(item.get("pushed_at")),
    )


class GitHubClient:
    """Async GitHub Search API client."""

    def __init__(self, token: str | None = None, *, timeout: float = 30.0) -> None:
        self._token = token
        self._timeout = timeout

    def _headers(self) -> dict[str, str]:
        headers = {
            "Accept": "application/vnd.github+json",
            "X-GitHub-Api-Version": "2022-11-28",
            "User-Agent": "open-source-secret-watcher",
        }
        if self._token:
            headers["Authorization"] = f"Bearer {self._token}"
        return headers

    async def _respect_rate_limit(self, response: httpx.Response) -> None:
        remaining = response.headers.get("X-RateLimit-Remaining")
        if remaining is not None and remaining.isdigit() and int(remaining) == 0:
            reset = response.headers.get("X-RateLimit-Reset")
            wait = 60.0
            if reset and reset.isdigit():
                wait = max(
                    1.0, int(reset) - datetime.now(timezone.utc).timestamp()
                )
            logger.warning("GitHub rate limit reached; sleeping %.0fs", wait)
            await asyncio.sleep(min(wait, 300.0))

    async def search(self, query: str, settings: DiscoverySettings) -> list[RepoMeta]:
        """Return up to ``settings.max_results`` public repos matching ``query``."""
        results: list[RepoMeta] = []
        per_page = min(settings.per_page, 100)
        page = 1

        async with httpx.AsyncClient(timeout=self._timeout) as client:
            while len(results) < settings.max_results:
                params = {
                    "q": query,
                    "sort": settings.sort,
                    "order": settings.order,
                    "per_page": per_page,
                    "page": page,
                }
                try:
                    resp = await client.get(
                        _API, params=params, headers=self._headers()
                    )
                except httpx.HTTPError as exc:
                    logger.error("GitHub request failed: %s", exc)
                    break

                if resp.status_code == 403:
                    await self._respect_rate_limit(resp)
                    continue
                if resp.status_code != 200:
                    logger.error(
                        "GitHub search returned %s: %s",
                        resp.status_code,
                        resp.text[:200],
                    )
                    break

                items = resp.json().get("items", [])
                if not items:
                    break
                results.extend(_to_meta(i) for i in items)

                await self._respect_rate_limit(resp)
                page += 1
                await asyncio.sleep(settings.request_interval_seconds)

        return results[: settings.max_results]


def build_queries(
    settings: DiscoverySettings, since: datetime | None = None
) -> list[str]:
    """Construct conservative, public-only search queries from configured keywords.

    Each query is scoped to public repositories. The date filter depends on mode:

    * Incremental (``settings.incremental`` and a ``since`` timestamp from a prior run):
      ``pushed:>=<since>`` — repos with activity since the last run, ANY creation date.
    * Otherwise: ``created:>=<today - created_within_days>`` — the recent-creation window.
    * The first incremental run (``since`` is None) falls back to the creation window.
    """
    date_filter = ""
    if settings.incremental and since is not None:
        # Repos pushed since our last discovery run, regardless of when created.
        date_filter = f" pushed:>={since.strftime('%Y-%m-%dT%H:%M:%SZ')}"
    elif settings.created_within_days > 0:
        # GitHub accepts an ISO date in `created:>=YYYY-MM-DD`.
        from datetime import timedelta

        start = (
            datetime.now(timezone.utc) - timedelta(days=settings.created_within_days)
        ).strftime("%Y-%m-%d")
        date_filter = f" created:>={start}"

    queries: list[str] = []
    for keyword in settings.keywords:
        queries.append(f"{keyword} in:file,name,description is:public{date_filter}")
    return queries
