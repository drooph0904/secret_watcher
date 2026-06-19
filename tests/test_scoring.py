from secret_watcher.config.settings import EntropySettings, ScoringSettings
from secret_watcher.parser.models import RawFinding
from secret_watcher.validators.patterns import Category
from secret_watcher.validators.scoring import ScoreContext, score_finding

# Constructed at runtime so the source file doesn't contain literal secret patterns.
_FAKE_STRIPE = "sk_live_" + "4eC39HqLyjWDarjtT1zdp7dcEXAMPLE12"

SCORING = ScoringSettings()
ENTROPY = EntropySettings()


def _finding(secret: str, file_path: str = "config.py", detector: str = "AWS"):
    return RawFinding(
        detector_name=detector, raw_secret=secret, file_path=file_path
    )


def test_aws_key_in_env_is_critical():
    finding = _finding("AKIAZX7QWMN4PLODKR3T", file_path=".env")
    scored = score_finding(
        finding,
        ScoreContext(repo_stars=5000, commit_age_days=1, seen_before=False),
        SCORING,
        ENTROPY,
    )
    assert scored.category == Category.AWS
    assert scored.confidence >= 0.6
    assert scored.risk_level in ("critical", "high")


def test_low_confidence_for_placeholder():
    finding = _finding("AKIAEXAMPLEEXAMPLE00", file_path="examples/sample.py")
    scored = score_finding(
        finding,
        ScoreContext(repo_stars=0, commit_age_days=400),
        SCORING,
        ENTROPY,
    )
    # Placeholder-ish + example path → lower risk than a real prod exposure.
    assert scored.risk_level in ("low", "medium")


def test_test_path_lowers_risk_vs_env():
    secret = _FAKE_STRIPE
    env = score_finding(
        _finding(secret, file_path=".env", detector="Stripe"),
        ScoreContext(repo_stars=1000, commit_age_days=1),
        SCORING,
        ENTROPY,
    )
    test = score_finding(
        _finding(secret, file_path="tests/test_payments.py", detector="Stripe"),
        ScoreContext(repo_stars=1000, commit_age_days=1),
        SCORING,
        ENTROPY,
    )
    assert env.risk_score > test.risk_score


def test_seen_before_increases_risk():
    secret = "ghp_" + "a" * 36
    base = score_finding(
        _finding(secret, detector="GitHub"),
        ScoreContext(repo_stars=10, commit_age_days=10, seen_before=False),
        SCORING,
        ENTROPY,
    )
    repeat = score_finding(
        _finding(secret, detector="GitHub"),
        ScoreContext(repo_stars=10, commit_age_days=10, seen_before=True),
        SCORING,
        ENTROPY,
    )
    assert repeat.risk_score > base.risk_score
