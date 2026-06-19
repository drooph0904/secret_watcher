"""Application configuration.

Settings are layered: TOML file (``config.toml`` by default) provides the bulk of
configuration, while secrets such as the GitHub token are read from the environment
(``GITHUB_TOKEN``). Everything is validated by Pydantic so a malformed config fails
loudly at startup rather than midway through a scan.
"""

from __future__ import annotations

import os
import tomllib
from pathlib import Path

from pydantic import BaseModel, Field


class DiscoverySettings(BaseModel):
    keywords: list[str] = Field(default_factory=lambda: ["env", "config", "secret"])
    max_results: int = 50
    per_page: int = 30
    sort: str = "updated"
    order: str = "desc"
    created_within_days: int = 30
    request_interval_seconds: float = 1.0
    # When True, after the first run discovery searches for repos PUSHED since the last
    # discovery run (any creation date) instead of using the created_within_days window.
    # The first run (no prior timestamp) still falls back to created_within_days.
    incremental: bool = False


class ScannerSettings(BaseModel):
    trufflehog_path: str = "trufflehog"
    max_concurrent_scans: int = 4
    scan_timeout_seconds: int = 900
    max_retries: int = 2
    retry_backoff_seconds: float = 5.0


class EntropySettings(BaseModel):
    min_length: int = 20
    base64_threshold: float = 4.0
    hex_threshold: float = 3.0


class ScoringSettings(BaseModel):
    regex_weight: float = 0.7
    entropy_weight: float = 0.3
    min_confidence: float = 0.3


class DatabaseSettings(BaseModel):
    url: str = "sqlite:///data/secretwatch.db"


class ReportSettings(BaseModel):
    output_dir: str = "reports"
    reporter_name: str = "Security Researcher"
    reporter_contact: str = "security@example.com"


class LoggingSettings(BaseModel):
    level: str = "INFO"
    file: str | None = "data/secretwatch.log"


class SecuritySettings(BaseModel):
    # When False (the safe default) the database stores only a masked preview and a
    # one-way fingerprint. When True, the raw secret is ALSO written to the
    # `findings.secret` column in plaintext. This is a deliberate foot-gun left in for
    # learning purposes — flipping it persists live third-party credentials, so it is
    # off by default and logged loudly when enabled. (Even when True, the tool still
    # never *uses* a credential — storing is not the same as authenticating.)
    store_raw_secrets: bool = False


class Settings(BaseModel):
    """Top-level, validated application settings."""

    discovery: DiscoverySettings = Field(default_factory=DiscoverySettings)
    scanner: ScannerSettings = Field(default_factory=ScannerSettings)
    entropy: EntropySettings = Field(default_factory=EntropySettings)
    scoring: ScoringSettings = Field(default_factory=ScoringSettings)
    database: DatabaseSettings = Field(default_factory=DatabaseSettings)
    reports: ReportSettings = Field(default_factory=ReportSettings)
    logging: LoggingSettings = Field(default_factory=LoggingSettings)
    security: SecuritySettings = Field(default_factory=SecuritySettings)

    # Populated from the environment, never from the TOML file.
    github_token: str | None = None

    @classmethod
    def load(cls, config_path: str | os.PathLike[str] | None = None) -> "Settings":
        """Load settings from a TOML file (if present) plus the environment.

        A missing config file is not an error — defaults are used. This keeps the
        tool runnable out of the box while still allowing full customisation.
        """
        data: dict = {}
        if config_path is not None:
            path = Path(config_path)
            if path.exists():
                with path.open("rb") as fh:
                    data = tomllib.load(fh)
        else:
            default = Path("config.toml")
            if default.exists():
                with default.open("rb") as fh:
                    data = tomllib.load(fh)

        settings = cls.model_validate(data)
        settings.github_token = os.environ.get("GITHUB_TOKEN")
        return settings
