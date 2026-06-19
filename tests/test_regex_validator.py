import pytest

from secret_watcher.validators.patterns import Category
from secret_watcher.validators.regex_validator import validate


@pytest.mark.parametrize(
    "value,category",
    [
        ("sk-ant-api03-" + "a" * 40, Category.ANTHROPIC),
        ("sk-proj-" + "a" * 40, Category.OPENAI),
        ("sk-" + "a" * 40, Category.OPENAI),
        ("AKIAZX7QWMN4PLODKR3T", Category.AWS),
        ("ghp_" + "a" * 36, Category.GITHUB),
        ("github_pat_" + "a" * 30, Category.GITHUB),
        ("AIza" + "a" * 35, Category.GOOGLE),
        ("sk_live_" + "a" * 24, Category.STRIPE),
        ("xoxb-" + "1" * 12, Category.SLACK),
    ],
)
def test_known_formats_classified(value, category):
    result = validate(value)
    assert result.category == category
    assert result.matched is True
    assert result.confidence >= 0.8


def test_placeholder_is_discounted():
    result = validate("sk-ant-api03-your_key_placeholder_xxxxxxxxxxxxxxxx")
    # Still recognises the shape but confidence is heavily reduced.
    assert result.matched is True
    assert result.confidence < 0.5


def test_unknown_short_string():
    result = validate("hello")
    assert result.category == Category.UNKNOWN
    assert result.matched is False


def test_generic_high_length_unknown_format():
    result = validate("ZmFrZS1zZWNyZXQtdmFsdWUtMTIzNDU2Nzg5MA")
    assert result.category in (Category.GENERIC, Category.UNKNOWN)
    assert result.matched is False


def test_detector_hint_fallback():
    # Does not match a regex but detector name hints AWS.
    result = validate("some-rotated-format-value-1234567890", detector_name="AWS")
    assert result.category == Category.AWS
    assert result.matched is False
