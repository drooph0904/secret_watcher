"""Shared CLI application context: settings, database, and adapter selection."""

from __future__ import annotations

import logging
from dataclasses import dataclass

from sqlalchemy import Engine
from sqlalchemy.orm import Session, sessionmaker

from ..config.settings import Settings
from ..database.session import (
    create_db_engine,
    init_db,
    make_session_factory,
)
from ..discovery.github_client import GitHubClient, RepoSource
from ..discovery.mock_client import MockGitHubClient
from ..logging_config import setup_logging
from ..scanner.mock_runner import MockRunner
from ..scanner.runner import Scanner, TruffleHogRunner


@dataclass(slots=True)
class AppContext:
    settings: Settings
    engine: Engine
    session_factory: sessionmaker[Session]
    mock: bool

    def repo_source(self) -> RepoSource:
        if self.mock:
            return MockGitHubClient()
        return GitHubClient(token=self.settings.github_token)

    def scanner(self) -> Scanner:
        if self.mock:
            return MockRunner()
        return TruffleHogRunner(self.settings.scanner)


def build_context(config_path: str | None = None, *, mock: bool = False) -> AppContext:
    settings = Settings.load(config_path)
    setup_logging(settings.logging.level, settings.logging.file)
    if settings.security.store_raw_secrets:
        logging.getLogger(__name__).warning(
            "store_raw_secrets is ENABLED — full raw credentials will be persisted in "
            "plaintext in the findings.secret column of %s. These are live third-party "
            "secrets; handle the database accordingly.",
            settings.database.url,
        )
    engine = create_db_engine(settings.database.url)
    init_db(engine)
    session_factory = make_session_factory(engine)
    return AppContext(
        settings=settings,
        engine=engine,
        session_factory=session_factory,
        mock=mock,
    )
