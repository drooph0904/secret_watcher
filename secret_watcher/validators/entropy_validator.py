"""Entropy-based detection.

High-entropy strings are more likely to be machine-generated secrets than ordinary
prose or identifiers. We compute Shannon entropy (bits per character) and compare it
against configurable thresholds, distinguishing hex-ish strings (lower expected
entropy) from base64-ish ones.
"""

from __future__ import annotations

import math
import re
from dataclasses import dataclass

_HEX_RE = re.compile(r"^[0-9a-fA-F]+$")
_BASE64_RE = re.compile(r"^[A-Za-z0-9+/_=-]+$")


@dataclass(slots=True)
class EntropyResult:
    entropy: float
    high_entropy: bool
    charset: str  # "hex", "base64", or "other"
    score: float  # normalised 0..1 contribution


def shannon_entropy(value: str) -> float:
    """Return the Shannon entropy of ``value`` in bits per character."""
    if not value:
        return 0.0
    counts: dict[str, int] = {}
    for ch in value:
        counts[ch] = counts.get(ch, 0) + 1
    length = len(value)
    entropy = 0.0
    for count in counts.values():
        p = count / length
        entropy -= p * math.log2(p)
    return entropy


def _charset(value: str) -> str:
    if _HEX_RE.match(value):
        return "hex"
    if _BASE64_RE.match(value):
        return "base64"
    return "other"


def analyse(
    value: str,
    *,
    min_length: int = 20,
    base64_threshold: float = 4.0,
    hex_threshold: float = 3.0,
) -> EntropyResult:
    """Analyse the entropy of ``value`` and return a normalised contribution."""
    value = (value or "").strip()
    entropy = shannon_entropy(value)
    charset = _charset(value)

    if len(value) < min_length:
        return EntropyResult(round(entropy, 3), False, charset, 0.0)

    threshold = hex_threshold if charset == "hex" else base64_threshold
    high = entropy >= threshold

    # Normalise: at the threshold -> ~0.5, scaling up toward the theoretical max
    # entropy for the charset (~4 bits hex, ~6 bits base64).
    ceiling = 4.0 if charset == "hex" else 6.0
    if entropy <= threshold:
        score = max(0.0, entropy / threshold) * 0.5
    else:
        span = max(ceiling - threshold, 1e-6)
        score = 0.5 + min(1.0, (entropy - threshold) / span) * 0.5

    return EntropyResult(round(entropy, 3), high, charset, round(score, 3))
