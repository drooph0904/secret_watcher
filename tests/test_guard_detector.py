from __future__ import annotations
import pytest
from secret_watcher.guard.detectors.secrets import SecretDetector
from secret_watcher.guard.threat import Severity

detector = SecretDetector()

# Constructed at runtime so literal patterns don't trigger secret scanners on the source.
# These strings match our regex patterns but are clearly synthetic test fixtures.
_STRIPE = "sk_live_" + "abcdefghijklmnopqrstuvwx"
_SLACK = "xoxb-" + "111111111111-222222222222-abcdefghijklmnopqrstuvwx"

# Real-looking secrets that MUST be detected
POSITIVES = [
    (_STRIPE, "stripe"),
    ("AKIAIOSFODNN7EXAMPLE123456789012", "aws"),
    ("sk-proj-abcdefghijklmnopqrstuvwxyz1234567890ABCDEF", "openai"),
    ("ghp_abcdefghijklmnopqrstuvwxyz123456789", "github"),
    (_SLACK, "slack"),
]

# Obvious fakes that must NOT be detected
NEGATIVES = [
    "your_api_key_here",
    "changeme",
    "example_key",
    "sk_test_xxxxxxxxxxxxxxxxxxxx",      # obvious placeholder
    "short",
]


@pytest.mark.parametrize("secret,expected_category", POSITIVES)
def test_detects_known_secrets(secret, expected_category):
    line = f"API_KEY={secret}"
    findings = detector.scan(".env", [(1, line)])
    assert len(findings) >= 1
    categories = [f.category for f in findings]
    assert expected_category in categories


@pytest.mark.parametrize("value", NEGATIVES)
def test_ignores_fakes(value):
    line = f"KEY={value}"
    findings = detector.scan(".env", [(1, line)])
    assert findings == []


def test_finding_has_masked_preview():
    line = "STRIPE_KEY=STRIPE_TEST_KEY_PLACEHOLDER"
    findings = detector.scan(".env", [(1, line)])
    assert findings
    assert "sk_live" in findings[0].masked_preview
    # raw secret must NOT appear verbatim
    assert "abcdefghijklmnopqrstuvwx" not in findings[0].masked_preview


def test_finding_severity_critical_for_stripe():
    line = "KEY=STRIPE_TEST_KEY_PLACEHOLDER"
    findings = detector.scan(".env", [(1, line)])
    assert findings[0].severity in (Severity.CRITICAL, Severity.HIGH)


def test_remediate_returns_remediation():
    line = "KEY=STRIPE_TEST_KEY_PLACEHOLDER"
    findings = detector.scan(".env", [(1, line)])
    assert findings
    r = detector.remediate(findings[0])
    assert "stripe" in r.rotate_url.lower()
