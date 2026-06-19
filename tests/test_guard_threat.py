from __future__ import annotations
from secret_watcher.guard.threat import Finding, Remediation, Severity, Threat


def test_severity_values():
    assert list(Severity) == [Severity.CRITICAL, Severity.HIGH, Severity.MEDIUM, Severity.LOW]


def test_severity_color():
    assert Severity.CRITICAL.color == "bold red"
    assert Severity.HIGH.color == "red"
    assert Severity.MEDIUM.color == "yellow"
    assert Severity.LOW.color == "dim"


def test_finding_fields():
    f = Finding(
        file_path=".env",
        line_number=4,
        category="stripe",
        severity=Severity.CRITICAL,
        masked_preview="sk_live_aBc…z4",
        detector_name="SecretDetector",
    )
    assert f.file_path == ".env"
    assert f.severity == Severity.CRITICAL


def test_remediation_fields():
    r = Remediation(
        rotate_url="https://dashboard.stripe.com/apikeys",
        gitignore_rule=".env",
        safe_alternative="STRIPE_SECRET_KEY env var",
        description="Stripe secret key",
    )
    assert "stripe" in r.rotate_url


def test_threat_protocol_structural():
    # Verify the Protocol is checkable at runtime
    import inspect
    assert inspect.isclass(Threat)
