"""Offline mock of the GitHub client for tests and demos.

Returns a deterministic set of public repositories so the discovery pipeline can be
exercised without a network connection or API token.
"""

from __future__ import annotations

from datetime import datetime, timezone

from ..config.settings import DiscoverySettings
from .models import RepoMeta


class MockGitHubClient:
    def __init__(self, repos: list[RepoMeta] | None = None) -> None:
        self._repos = repos or _DEFAULT_REPOS

    async def search(self, query: str, settings: DiscoverySettings) -> list[RepoMeta]:
        return self._repos[: settings.max_results]


_DEFAULT_REPOS: list[RepoMeta] = [
    RepoMeta(
        url="https://github.com/octocat/demo-config",
        full_name="octocat/demo-config",
        owner="octocat",
        name="demo-config",
        stars=12,
        language="Python",
        description="Sample config repo",
        created_at=datetime(2026, 5, 30, tzinfo=timezone.utc),
        pushed_at=datetime(2026, 6, 1, tzinfo=timezone.utc),
    ),
    RepoMeta(
        url="https://github.com/example/env-sample",
        full_name="example/env-sample",
        owner="example",
        name="env-sample",
        stars=340,
        language="JavaScript",
        description="Environment sample files",
        created_at=datetime(2026, 5, 20, tzinfo=timezone.utc),
        pushed_at=datetime(2026, 6, 2, tzinfo=timezone.utc),
    ),
]
