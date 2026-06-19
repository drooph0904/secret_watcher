"""Discovery data types."""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime


@dataclass(slots=True)
class RepoMeta:
    """Normalised metadata for a discovered public repository."""

    url: str
    full_name: str
    owner: str
    name: str
    stars: int = 0
    language: str | None = None
    description: str | None = None
    created_at: datetime | None = None
    pushed_at: datetime | None = None
