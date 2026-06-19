"""Normalised representation of a TruffleHog finding.

The raw secret is carried here transiently so the validation/scoring layer can
inspect its *format* (length, prefix, entropy). It is never written to the database
or logs — only the derived preview/fingerprint are persisted downstream.
"""

from __future__ import annotations

from dataclasses import dataclass, field


@dataclass(slots=True)
class RawFinding:
    """A single secret candidate parsed from TruffleHog JSON output."""

    detector_name: str
    raw_secret: str
    repository: str = ""
    file_path: str = ""
    line_number: int | None = None
    commit_hash: str = ""
    source: str = "trufflehog"
    extra: dict = field(default_factory=dict)
