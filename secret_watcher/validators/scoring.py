"""Combined confidence and risk scoring.

This module ties the regex and entropy layers together into a single confidence
score, classifies the secret, and derives a risk level (Critical/High/Medium/Low)
from the factors the project cares about: secret category, confidence, exposure
location, repository popularity, commit age, and exposure history.

Like the rest of the validator package, scoring is pure and offline.
"""

from __future__ import annotations

import math
from dataclasses import dataclass

from ..config.settings import EntropySettings, ScoringSettings
from ..parser.models import RawFinding
from . import entropy_validator, regex_validator
from .patterns import Category

# Relative severity of each credential category (0..1).
CATEGORY_SEVERITY: dict[str, float] = {
    Category.AWS: 1.0,
    Category.ANTHROPIC: 0.95,
    Category.OPENAI: 0.95,
    Category.STRIPE: 0.95,
    Category.GITHUB: 0.9,
    Category.AZURE: 0.9,
    Category.GOOGLE: 0.85,
    Category.SLACK: 0.7,
    Category.GENERIC: 0.5,
    Category.UNKNOWN: 0.3,
}

# Risk-score factor weights (sum to 1.0).
_W_CATEGORY = 0.40
_W_CONFIDENCE = 0.25
_W_LOCATION = 0.15
_W_POPULARITY = 0.10
_W_RECENCY = 0.10

_HIGH_RISK_PATHS = (".env", ".pem", "credentials", "id_rsa", ".npmrc", "secrets", "prod")
_MED_RISK_PATHS = ("config", "settings", ".yaml", ".yml", ".json", ".ini", ".tfvars")
_LOW_RISK_PATHS = ("test", "spec", "example", "sample", "fixture", "mock", "docs", "readme")


@dataclass(slots=True)
class ScoreContext:
    """External signals about the exposure, supplied by the caller."""

    repo_stars: int = 0
    commit_age_days: int | None = None
    seen_before: bool = False


@dataclass(slots=True)
class ScoredFinding:
    category: str
    confidence: float
    risk_level: str
    risk_score: float
    entropy: float
    detection_source: str
    regex_matched: bool
    reason: str


def _location_factor(file_path: str) -> float:
    path = (file_path or "").lower()
    if any(token in path for token in _HIGH_RISK_PATHS):
        return 1.0
    if any(token in path for token in _LOW_RISK_PATHS):
        return 0.3
    if any(token in path for token in _MED_RISK_PATHS):
        return 0.6
    return 0.5


def _popularity_factor(stars: int) -> float:
    # log10 scale: ~10k stars saturates to 1.0.
    return min(1.0, math.log10(max(stars, 0) + 1) / 4.0)


def _recency_factor(commit_age_days: int | None) -> float:
    if commit_age_days is None:
        return 0.5
    return max(0.0, 1.0 - commit_age_days / 365.0)


def _risk_level(score: float) -> str:
    if score >= 80:
        return "critical"
    if score >= 60:
        return "high"
    if score >= 40:
        return "medium"
    return "low"


def score_finding(
    finding: RawFinding,
    context: ScoreContext,
    scoring: ScoringSettings,
    entropy_cfg: EntropySettings,
) -> ScoredFinding:
    """Produce a fully scored finding from a raw TruffleHog finding + context."""
    regex_res = regex_validator.validate(finding.raw_secret, finding.detector_name)
    entropy_res = entropy_validator.analyse(
        finding.raw_secret,
        min_length=entropy_cfg.min_length,
        base64_threshold=entropy_cfg.base64_threshold,
        hex_threshold=entropy_cfg.hex_threshold,
    )

    # Combined confidence. A strong regex match dominates; entropy nudges it.
    confidence = (
        scoring.regex_weight * regex_res.confidence
        + scoring.entropy_weight * entropy_res.score
    )
    confidence = round(min(1.0, max(0.0, confidence)), 3)

    category = regex_res.category
    severity = CATEGORY_SEVERITY.get(category, 0.3)

    risk_raw = (
        _W_CATEGORY * severity
        + _W_CONFIDENCE * confidence
        + _W_LOCATION * _location_factor(finding.file_path)
        + _W_POPULARITY * _popularity_factor(context.repo_stars)
        + _W_RECENCY * _recency_factor(context.commit_age_days)
    ) * 100.0

    if context.seen_before:
        # Exposure history: a credential exposed repeatedly is higher risk.
        risk_raw = min(100.0, risk_raw + 5.0)

    risk_score = round(risk_raw, 2)

    detection_source = "regex+entropy" if regex_res.matched else "entropy/heuristic"

    return ScoredFinding(
        category=category,
        confidence=confidence,
        risk_level=_risk_level(risk_score),
        risk_score=risk_score,
        entropy=entropy_res.entropy,
        detection_source=detection_source,
        regex_matched=regex_res.matched,
        reason=regex_res.reason,
    )
