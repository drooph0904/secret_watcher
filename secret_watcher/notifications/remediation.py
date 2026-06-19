"""Remediation guidance.

Maps a secret category to provider-specific rotation advice plus the universal steps
every leak warrants (purge history, use env vars / secret managers, .gitignore,
pre-commit scanning).
"""

from __future__ import annotations

from ..validators.patterns import Category

_ROTATION: dict[str, str] = {
    Category.OPENAI: "Revoke the key in the OpenAI dashboard (API keys) and issue a new one.",
    Category.ANTHROPIC: "Revoke the key in the Anthropic Console and generate a replacement.",
    Category.AWS: "Deactivate and delete the access key in AWS IAM, then rotate to a new key; review CloudTrail for misuse.",
    Category.GITHUB: "Revoke the token in GitHub Developer settings (Personal access tokens) and create a new scoped token.",
    Category.GOOGLE: "Delete/regenerate the key in Google Cloud Console (APIs & Services > Credentials) and restrict it.",
    Category.STRIPE: "Roll the key in the Stripe Dashboard (Developers > API keys) and review recent API activity.",
    Category.SLACK: "Revoke the token in Slack app management and reinstall the app to mint a fresh token.",
    Category.AZURE: "Rotate the key/secret in the Azure portal (Access keys or App registrations) and audit access logs.",
    Category.GENERIC: "Treat as compromised: rotate the underlying credential at its source immediately.",
    Category.UNKNOWN: "Treat as compromised: identify the owning system and rotate the credential.",
}

_UNIVERSAL_STEPS: list[str] = [
    "Rotate the exposed credential immediately — assume it is compromised.",
    "Remove the secret from the entire git history (e.g. `git filter-repo` or BFG), "
    "not just the latest commit; rewriting history is required because the value "
    "remains in old commits otherwise.",
    "Move secrets out of source code into environment variables.",
    "Adopt a secret manager (AWS Secrets Manager, GCP Secret Manager, HashiCorp Vault, "
    "Doppler, etc.) for storage and injection at runtime.",
    "Add the offending files/patterns (e.g. `.env`, `*.pem`) to `.gitignore`.",
    "Install pre-commit secret scanning (e.g. TruffleHog, gitleaks, detect-secrets) "
    "to prevent recurrence.",
]


def rotation_advice(category: str) -> str:
    return _ROTATION.get(category, _ROTATION[Category.UNKNOWN])


def remediation_steps(category: str) -> list[str]:
    """Full remediation checklist: provider-specific rotation first, then universals."""
    return [rotation_advice(category), *_UNIVERSAL_STEPS[1:]]
