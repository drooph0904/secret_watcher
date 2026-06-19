"""Parse TruffleHog v3 JSON output into :class:`RawFinding` objects.

TruffleHog emits newline-delimited JSON (one object per finding). This parser is
tolerant of blank lines, non-JSON log noise, and missing fields so a single
malformed line never aborts a whole scan.
"""

from __future__ import annotations

import json
import logging

from .models import RawFinding

logger = logging.getLogger(__name__)


def _git_metadata(record: dict) -> dict:
    """Extract the Git source metadata block, tolerating shape variations."""
    meta = record.get("SourceMetadata") or {}
    data = meta.get("Data") or {}
    # TruffleHog nests by source type, e.g. {"Git": {...}} or {"Github": {...}}.
    for key in ("Git", "Github", "GitHub", "Filesystem"):
        if key in data and isinstance(data[key], dict):
            return data[key]
    return {}


def parse_record(record: dict) -> RawFinding | None:
    """Convert a single decoded JSON object into a :class:`RawFinding`."""
    raw = record.get("Raw") or record.get("RawV2") or ""
    if not raw:
        return None

    git = _git_metadata(record)
    line = git.get("line")
    try:
        line_number = int(line) if line is not None else None
    except (TypeError, ValueError):
        line_number = None

    return RawFinding(
        detector_name=str(record.get("DetectorName") or "Unknown"),
        raw_secret=str(raw),
        repository=str(git.get("repository") or ""),
        file_path=str(git.get("file") or ""),
        line_number=line_number,
        commit_hash=str(git.get("commit") or ""),
        source="trufflehog",
        extra={
            "decoder": record.get("DecoderName"),
            "detector_type": record.get("DetectorType"),
        },
    )


def parse_output(output: str) -> list[RawFinding]:
    """Parse newline-delimited TruffleHog JSON into a list of findings."""
    findings: list[RawFinding] = []
    for lineno, line in enumerate(output.splitlines(), start=1):
        line = line.strip()
        if not line or not line.startswith("{"):
            continue
        try:
            record = json.loads(line)
        except json.JSONDecodeError:
            logger.debug("Skipping non-JSON TruffleHog output on line %d", lineno)
            continue
        finding = parse_record(record)
        if finding is not None:
            findings.append(finding)
    return findings
