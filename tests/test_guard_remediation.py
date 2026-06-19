from __future__ import annotations

import pytest

from secret_watcher.guard.remediation import get_remediation
from secret_watcher.validators.patterns import Category


KNOWN_CATEGORIES = [
    Category.OPENAI,
    Category.ANTHROPIC,
    Category.AWS,
    Category.GITHUB,
    Category.GOOGLE,
    Category.STRIPE,
    Category.SLACK,
    Category.AZURE,
    Category.GENERIC,
    Category.UNKNOWN,
    "database_url",
    "redis_url",
    "jwt_secret",
    "private_key",
    "sendgrid",
    "twilio",
]


@pytest.mark.parametrize("category", KNOWN_CATEGORIES)
def test_remediation_complete(category):
    r = get_remediation(category)
    assert r.rotate_url != ""
    assert r.gitignore_rule != ""
    assert r.safe_alternative != ""
    assert r.description != ""


def test_unknown_category_returns_generic():
    r = get_remediation("some_future_detector")
    assert r.description != ""
    assert r.safe_alternative != ""
