"""Known-credential format definitions.

Each :class:`SecretPattern` describes how a particular provider's credential is
*shaped* — its regex, length bounds, and a base confidence reflecting how specific
the pattern is. These are used purely for classification and false-positive
reduction. **Nothing here contacts a network or validates a credential.**
"""

from __future__ import annotations

import re
from dataclasses import dataclass


class Category:
    OPENAI = "openai"
    ANTHROPIC = "anthropic"
    AWS = "aws"
    GITHUB = "github"
    GOOGLE = "google"
    STRIPE = "stripe"
    SLACK = "slack"
    AZURE = "azure"
    GENERIC = "generic"
    UNKNOWN = "unknown"


@dataclass(frozen=True, slots=True)
class SecretPattern:
    name: str
    category: str
    regex: re.Pattern[str]
    min_length: int
    base_confidence: float
    description: str


# Ordered most-specific first so the first match wins.
PATTERNS: list[SecretPattern] = [
    SecretPattern(
        name="anthropic_api_key",
        category=Category.ANTHROPIC,
        regex=re.compile(r"sk-ant-[A-Za-z0-9]{2,}-[A-Za-z0-9_-]{20,}"),
        min_length=40,
        base_confidence=0.97,
        description="Anthropic API key (sk-ant-...)",
    ),
    SecretPattern(
        name="openai_project_key",
        category=Category.OPENAI,
        regex=re.compile(r"sk-proj-[A-Za-z0-9_-]{20,}"),
        min_length=40,
        base_confidence=0.95,
        description="OpenAI project API key (sk-proj-...)",
    ),
    SecretPattern(
        name="openai_api_key",
        category=Category.OPENAI,
        regex=re.compile(r"sk-[A-Za-z0-9]{32,}"),
        min_length=40,
        base_confidence=0.9,
        description="OpenAI API key (sk-...)",
    ),
    SecretPattern(
        name="aws_access_key_id",
        category=Category.AWS,
        regex=re.compile(r"(?:AKIA|ASIA|AGPA|AIDA|AROA|ANPA)[0-9A-Z]{16}"),
        min_length=20,
        base_confidence=0.95,
        description="AWS access key ID",
    ),
    SecretPattern(
        name="github_pat",
        category=Category.GITHUB,
        regex=re.compile(r"github_pat_[A-Za-z0-9_]{22,}"),
        min_length=30,
        base_confidence=0.97,
        description="GitHub fine-grained personal access token",
    ),
    SecretPattern(
        name="github_token",
        category=Category.GITHUB,
        regex=re.compile(r"gh[pousr]_[A-Za-z0-9]{36,}"),
        min_length=40,
        base_confidence=0.95,
        description="GitHub token (ghp_/gho_/ghu_/ghs_/ghr_)",
    ),
    SecretPattern(
        name="google_api_key",
        category=Category.GOOGLE,
        regex=re.compile(r"AIza[0-9A-Za-z_-]{35}"),
        min_length=39,
        base_confidence=0.92,
        description="Google API key (AIza...)",
    ),
    SecretPattern(
        name="stripe_secret_key",
        category=Category.STRIPE,
        regex=re.compile(r"(?:sk|rk)_(?:live|test)_[0-9A-Za-z]{24,}"),
        min_length=30,
        base_confidence=0.93,
        description="Stripe secret/restricted key",
    ),
    SecretPattern(
        name="slack_token",
        category=Category.SLACK,
        regex=re.compile(r"xox[baprs]-[0-9A-Za-z-]{10,}"),
        min_length=15,
        base_confidence=0.92,
        description="Slack token (xoxb/xoxa/xoxp/xoxr/xoxs)",
    ),
    SecretPattern(
        name="azure_storage_key",
        category=Category.AZURE,
        regex=re.compile(r"AccountKey=[A-Za-z0-9+/]{86}=="),
        min_length=96,
        base_confidence=0.9,
        description="Azure Storage account key (connection string)",
    ),
    SecretPattern(
        name="azure_client_secret",
        category=Category.AZURE,
        regex=re.compile(r"[A-Za-z0-9~._-]{3}8Q~[A-Za-z0-9~._-]{34}"),
        min_length=40,
        base_confidence=0.85,
        description="Azure AD client secret",
    ),
]


# Fallback mapping from TruffleHog detector names to our categories, used when the
# raw value does not match one of the regexes above (e.g. provider rotated format).
DETECTOR_CATEGORY_MAP: dict[str, str] = {
    "openai": Category.OPENAI,
    "anthropic": Category.ANTHROPIC,
    "aws": Category.AWS,
    "github": Category.GITHUB,
    "gcp": Category.GOOGLE,
    "google": Category.GOOGLE,
    "gcpapikey": Category.GOOGLE,
    "stripe": Category.STRIPE,
    "slack": Category.SLACK,
    "slackwebhook": Category.SLACK,
    "azure": Category.AZURE,
    "azurestorage": Category.AZURE,
}


def category_from_detector(detector_name: str) -> str | None:
    """Best-effort category from a TruffleHog detector name."""
    key = detector_name.lower().replace(" ", "").replace("_", "")
    return DETECTOR_CATEGORY_MAP.get(key)
