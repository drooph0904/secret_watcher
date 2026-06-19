"""Regex-based format validation.

Given a candidate string, decide whether it *resembles* a known credential format,
which category it belongs to, and how confident we are. This is a pure,
offline classifier — it makes no network calls, never tests a credential, and never
determines whether a credential is active. Its only job is classification and
false-positive reduction.
"""

from __future__ import annotations

import re
from dataclasses import dataclass

from .patterns import PATTERNS, Category, SecretPattern, category_from_detector

# Strings that are obviously placeholders, not real secrets.
_OBVIOUS_FAKE = re.compile(
    r"(?i)(example|placeholder|your[_-]?key|dummy|test[_-]?key|xxxx+|change[_-]?me|"
    r"<.*?>|\{\{.*?\}\}|0{8,}|1234567|abcdef0|redacted)"
)


@dataclass(slots=True)
class RegexResult:
    category: str
    confidence: float
    matched: bool
    pattern_name: str | None = None
    reason: str = ""


def _looks_fake(value: str) -> bool:
    return bool(_OBVIOUS_FAKE.search(value))


def _matches(pattern: SecretPattern, value: str) -> bool:
    if len(value) < pattern.min_length:
        return False
    return pattern.regex.search(value) is not None


def validate(value: str, detector_name: str | None = None) -> RegexResult:
    """Classify ``value`` against known credential formats.

    Returns a :class:`RegexResult` with a category, a confidence in ``[0, 1]``, and
    whether a known format matched. A detector-name hint (from TruffleHog) is used
    only as a weak fallback when no regex matches.
    """
    value = (value or "").strip()
    if not value:
        return RegexResult(Category.UNKNOWN, 0.0, False, reason="empty")

    fake = _looks_fake(value)

    for pattern in PATTERNS:
        if _matches(pattern, value):
            confidence = pattern.base_confidence
            if fake:
                # Strong format match but placeholder-looking text — discount hard.
                confidence *= 0.3
                return RegexResult(
                    pattern.category,
                    round(confidence, 3),
                    True,
                    pattern.name,
                    reason="format match but looks like a placeholder",
                )
            return RegexResult(
                pattern.category,
                round(confidence, 3),
                True,
                pattern.name,
                reason="matched known format",
            )

    # No structural match. Fall back to a detector-name hint if available.
    hinted = category_from_detector(detector_name) if detector_name else None
    if hinted:
        confidence = 0.4 if not fake else 0.15
        return RegexResult(
            hinted,
            confidence,
            False,
            reason="no format match; categorised from detector name",
        )

    # Unknown shape. Generic if it at least looks secret-ish in length, else unknown.
    if len(value) >= 16 and not fake:
        return RegexResult(
            Category.GENERIC, 0.25, False, reason="no known format; generic candidate"
        )
    return RegexResult(
        Category.UNKNOWN,
        0.1 if not fake else 0.0,
        False,
        reason="no known format",
    )
