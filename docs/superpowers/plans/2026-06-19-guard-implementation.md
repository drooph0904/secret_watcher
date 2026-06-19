# Secret Watcher Guard — Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Add a `guard` module to `secret_watcher` that hooks into `git commit`, scans staged files for secrets using the existing regex + entropy validators, blocks the commit with a Rich UX + per-category remediation, and optionally runs an LLM deeper scan when the local scan is clean.

**Architecture:** New `secret_watcher/guard/` module with a `Threat` protocol for plug-in detectors. The existing `regex_validator` and `entropy_validator` are called directly by `SecretDetector` — no duplication. The CLI gets a `guard` sub-app (`secretwatch guard install/uninstall/scan/set-key`). A `.pre-commit-hooks.yaml` at repo root enables the `pre-commit` framework integration.

**Tech Stack:** Python 3.12+, Typer, Rich, keyring>=24, httpx (already a dep), pytest, subprocess (stdlib)

## Global Constraints

- Python 3.12+ only — use `str | None` unions, `slots=True` dataclasses, `from __future__ import annotations`
- Never store or log raw secrets — use `security.mask_secret()` for all display, `security.fingerprint()` for dedup
- All new files in `secret_watcher/guard/` — zero changes to existing modules except `cli/main.py` and `pyproject.toml`
- Tests go in `tests/` flat (matching existing pattern), named `test_guard_*.py`
- No placeholders — every step contains complete, runnable code
- Run `pytest -q` after every task to confirm nothing is broken

---

## File Map

| File | Status | Responsibility |
|---|---|---|
| `secret_watcher/guard/__init__.py` | Create | Package marker |
| `secret_watcher/guard/threat.py` | Create | `Severity`, `Finding`, `Remediation` dataclasses + `Threat` Protocol |
| `secret_watcher/guard/remediation.py` | Create | Static lookup: category → `Remediation` |
| `secret_watcher/guard/detectors/__init__.py` | Create | Package marker + `DETECTORS` registry |
| `secret_watcher/guard/detectors/secrets.py` | Create | `SecretDetector` — wraps regex + entropy validators |
| `secret_watcher/guard/scanner.py` | Create | `get_staged_lines()` + `scan_staged()` |
| `secret_watcher/guard/ui.py` | Create | Rich terminal output |
| `secret_watcher/guard/hook.py` | Create | `install_hook()` / `uninstall_hook()` |
| `secret_watcher/guard/ai_scan.py` | Create | Optional OpenAI deeper scan |
| `secret_watcher/cli/main.py` | Modify | Add `guard` Typer sub-app |
| `pyproject.toml` | Modify | Add `keyring>=24` dependency |
| `.pre-commit-hooks.yaml` | Create | `pre-commit` framework hook definition |
| `tests/test_guard_threat.py` | Create | Unit tests for dataclasses |
| `tests/test_guard_remediation.py` | Create | Remediation lookup completeness |
| `tests/test_guard_detector.py` | Create | SecretDetector against real strings |
| `tests/test_guard_scanner.py` | Create | Diff parser + full scan pipeline |
| `tests/test_guard_hook.py` | Create | Hook install/uninstall in temp git repo |

---

## Task 1: Core Types — `threat.py`

**Files:**
- Create: `secret_watcher/guard/__init__.py`
- Create: `secret_watcher/guard/threat.py`
- Test: `tests/test_guard_threat.py`

**Interfaces:**
- Produces:
  - `Severity(str, Enum)` with values `CRITICAL`, `HIGH`, `MEDIUM`, `LOW` and `.color: str` property
  - `Finding(file_path: str, line_number: int, category: str, severity: Severity, masked_preview: str, detector_name: str)`
  - `Remediation(rotate_url: str, gitignore_rule: str, safe_alternative: str, description: str)`
  - `Threat` Protocol: `name: str`, `scan(file_path, added_lines) -> list[Finding]`, `remediate(finding) -> Remediation`

- [ ] **Step 1: Write the failing tests**

```python
# tests/test_guard_threat.py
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
```

- [ ] **Step 2: Run tests — confirm they fail**

```bash
cd /Users/salescode/development/secret_watcher
source .venv/bin/activate
pytest tests/test_guard_threat.py -v
```

Expected: `ModuleNotFoundError: No module named 'secret_watcher.guard'`

- [ ] **Step 3: Create package marker**

```python
# secret_watcher/guard/__init__.py
```
(empty file)

- [ ] **Step 4: Implement `threat.py`**

```python
# secret_watcher/guard/threat.py
from __future__ import annotations

from dataclasses import dataclass
from enum import Enum
from typing import Protocol, runtime_checkable


class Severity(str, Enum):
    CRITICAL = "CRITICAL"
    HIGH = "HIGH"
    MEDIUM = "MEDIUM"
    LOW = "LOW"

    @property
    def color(self) -> str:
        return {
            "CRITICAL": "bold red",
            "HIGH": "red",
            "MEDIUM": "yellow",
            "LOW": "dim",
        }[self.value]


@dataclass(slots=True)
class Finding:
    file_path: str
    line_number: int
    category: str
    severity: Severity
    masked_preview: str
    detector_name: str


@dataclass(slots=True)
class Remediation:
    rotate_url: str
    gitignore_rule: str
    safe_alternative: str
    description: str


@runtime_checkable
class Threat(Protocol):
    name: str

    def scan(
        self, file_path: str, added_lines: list[tuple[int, str]]
    ) -> list[Finding]: ...

    def remediate(self, finding: Finding) -> Remediation: ...
```

- [ ] **Step 5: Run tests — confirm they pass**

```bash
pytest tests/test_guard_threat.py -v
```

Expected: `5 passed`

- [ ] **Step 6: Commit**

```bash
git add secret_watcher/guard/__init__.py secret_watcher/guard/threat.py tests/test_guard_threat.py
git commit -m "feat(guard): add core types — Severity, Finding, Remediation, Threat protocol"
```

---

## Task 2: Remediation Lookup

**Files:**
- Create: `secret_watcher/guard/remediation.py`
- Test: `tests/test_guard_remediation.py`

**Interfaces:**
- Consumes: `Remediation` from `secret_watcher.guard.threat`
- Produces: `get_remediation(category: str) -> Remediation`

- [ ] **Step 1: Write the failing tests**

```python
# tests/test_guard_remediation.py
from __future__ import annotations
import pytest
from secret_watcher.guard.remediation import get_remediation
from secret_watcher.validators.patterns import Category


KNOWN_CATEGORIES = [
    Category.OPENAI, Category.ANTHROPIC, Category.AWS, Category.GITHUB,
    Category.GOOGLE, Category.STRIPE, Category.SLACK, Category.AZURE,
    Category.GENERIC, Category.UNKNOWN,
    "database_url", "redis_url", "jwt_secret", "private_key",
    "sendgrid", "twilio",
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
```

- [ ] **Step 2: Run tests — confirm they fail**

```bash
pytest tests/test_guard_remediation.py -v
```

Expected: `ImportError: cannot import name 'get_remediation'`

- [ ] **Step 3: Implement `remediation.py`**

```python
# secret_watcher/guard/remediation.py
from __future__ import annotations

from secret_watcher.guard.threat import Remediation
from secret_watcher.validators.patterns import Category

_FALLBACK = Remediation(
    rotate_url="Check your provider's security dashboard",
    gitignore_rule="the file containing this value",
    safe_alternative="Store in an environment variable and load with os.environ",
    description="Unknown secret type",
)

_TABLE: dict[str, Remediation] = {
    Category.STRIPE: Remediation(
        rotate_url="https://dashboard.stripe.com/apikeys",
        gitignore_rule=".env",
        safe_alternative="STRIPE_SECRET_KEY env var",
        description="Stripe secret/restricted key",
    ),
    Category.AWS: Remediation(
        rotate_url="https://console.aws.amazon.com/iam/home#/security_credentials",
        gitignore_rule="the file containing this key",
        safe_alternative="AWS_ACCESS_KEY_ID + AWS_SECRET_ACCESS_KEY env vars, or ~/.aws/credentials",
        description="AWS access key",
    ),
    Category.OPENAI: Remediation(
        rotate_url="https://platform.openai.com/api-keys",
        gitignore_rule=".env",
        safe_alternative="OPENAI_API_KEY env var",
        description="OpenAI API key",
    ),
    Category.ANTHROPIC: Remediation(
        rotate_url="https://console.anthropic.com/settings/keys",
        gitignore_rule=".env",
        safe_alternative="ANTHROPIC_API_KEY env var",
        description="Anthropic API key",
    ),
    Category.GITHUB: Remediation(
        rotate_url="https://github.com/settings/tokens",
        gitignore_rule="the file containing this token",
        safe_alternative="GITHUB_TOKEN env var",
        description="GitHub personal access token",
    ),
    Category.GOOGLE: Remediation(
        rotate_url="https://console.cloud.google.com/iam-admin/serviceaccounts",
        gitignore_rule="*.json  service-account.json",
        safe_alternative="GOOGLE_APPLICATION_CREDENTIALS env var pointing to file outside repo",
        description="Google API key or service account credential",
    ),
    Category.SLACK: Remediation(
        rotate_url="https://api.slack.com/apps → OAuth & Permissions → Revoke",
        gitignore_rule="the file containing this token",
        safe_alternative="SLACK_BOT_TOKEN env var",
        description="Slack bot token or webhook",
    ),
    Category.AZURE: Remediation(
        rotate_url="https://portal.azure.com/#view/Microsoft_Azure_Storage/StorageAccountMenuBlade",
        gitignore_rule="the file containing this key",
        safe_alternative="AZURE_STORAGE_CONNECTION_STRING env var",
        description="Azure storage key or client secret",
    ),
    "database_url": Remediation(
        rotate_url="Your database provider console — change the password",
        gitignore_rule="the file containing this URL (e.g. .env, docker-compose.yml)",
        safe_alternative="DATABASE_URL env var",
        description="Database connection URL with embedded credentials",
    ),
    "redis_url": Remediation(
        rotate_url="Your Redis config — update the AUTH password and restart",
        gitignore_rule="the file containing this URL",
        safe_alternative="REDIS_URL env var",
        description="Redis URL with embedded password",
    ),
    "jwt_secret": Remediation(
        rotate_url="Rotate the secret in your app config — this invalidates ALL existing tokens",
        gitignore_rule="the config file containing this secret",
        safe_alternative="SECRET_KEY env var",
        description="JWT signing secret",
    ),
    "private_key": Remediation(
        rotate_url="Generate a new keypair: ssh-keygen -t ed25519  |  Remove the old key from authorized_keys / GitHub SSH keys",
        gitignore_rule="*.pem  *.key  id_rsa  id_ed25519",
        safe_alternative="Never commit private key files. Reference them by path outside the repo.",
        description="RSA or SSH private key",
    ),
    "sendgrid": Remediation(
        rotate_url="https://app.sendgrid.com/settings/api_keys",
        gitignore_rule=".env",
        safe_alternative="SENDGRID_API_KEY env var",
        description="SendGrid API key",
    ),
    "twilio": Remediation(
        rotate_url="https://console.twilio.com/us1/account/keys-credentials/api-keys",
        gitignore_rule=".env",
        safe_alternative="TWILIO_AUTH_TOKEN env var",
        description="Twilio API key or auth token",
    ),
    Category.GENERIC: Remediation(
        rotate_url="Check your provider's security dashboard and revoke this key",
        gitignore_rule="the file containing this value",
        safe_alternative="Store in an environment variable and load with os.environ",
        description="Generic high-entropy secret",
    ),
    Category.UNKNOWN: _FALLBACK,
}


def get_remediation(category: str) -> Remediation:
    """Return remediation advice for a finding category. Never raises."""
    return _TABLE.get(category, _FALLBACK)
```

- [ ] **Step 4: Run tests — confirm they pass**

```bash
pytest tests/test_guard_remediation.py -v
```

Expected: `18 passed`

- [ ] **Step 5: Commit**

```bash
git add secret_watcher/guard/remediation.py tests/test_guard_remediation.py
git commit -m "feat(guard): add remediation lookup table for 16 secret categories"
```

---

## Task 3: SecretDetector

**Files:**
- Create: `secret_watcher/guard/detectors/__init__.py`
- Create: `secret_watcher/guard/detectors/secrets.py`
- Test: `tests/test_guard_detector.py`

**Interfaces:**
- Consumes:
  - `regex_validator.validate(value: str) -> RegexResult` (category, confidence, matched)
  - `entropy_validator.analyse(value: str) -> EntropyResult` (entropy, high_entropy, score)
  - `security.mask_secret(raw: str) -> str`
  - `Finding`, `Remediation`, `Severity` from `secret_watcher.guard.threat`
  - `get_remediation(category: str) -> Remediation` from `secret_watcher.guard.remediation`
- Produces:
  - `SecretDetector` class with `name = "SecretDetector"`
  - `SecretDetector().scan(file_path: str, added_lines: list[tuple[int, str]]) -> list[Finding]`
  - `SecretDetector().remediate(finding: Finding) -> Remediation`
  - `DETECTORS: list[Threat]` registry in `detectors/__init__.py`

- [ ] **Step 1: Write the failing tests**

```python
# tests/test_guard_detector.py
from __future__ import annotations
import pytest
from secret_watcher.guard.detectors.secrets import SecretDetector
from secret_watcher.guard.threat import Severity

detector = SecretDetector()

# Real-looking secrets that MUST be detected
POSITIVES = [
    ("STRIPE_TEST_KEY_PLACEHOLDER", "stripe"),
    ("AKIAIOSFODNN7EXAMPLE123456789012", "aws"),
    ("sk-proj-abcdefghijklmnopqrstuvwxyz1234567890ABCDEF", "openai"),
    ("ghp_abcdefghijklmnopqrstuvwxyz123456789", "github"),
    ("SLACK_TEST_TOKEN_PLACEHOLDER", "slack"),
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
```

- [ ] **Step 2: Run tests — confirm they fail**

```bash
pytest tests/test_guard_detector.py -v
```

Expected: `ImportError: cannot import name 'SecretDetector'`

- [ ] **Step 3: Create detectors package marker**

```python
# secret_watcher/guard/detectors/__init__.py
from __future__ import annotations
from secret_watcher.guard.detectors.secrets import SecretDetector
from secret_watcher.guard.threat import Threat

DETECTORS: list[Threat] = [SecretDetector()]
```

- [ ] **Step 4: Implement `secrets.py`**

```python
# secret_watcher/guard/detectors/secrets.py
from __future__ import annotations

import re
from dataclasses import dataclass

from secret_watcher.guard.remediation import get_remediation
from secret_watcher.guard.threat import Finding, Remediation, Severity
from secret_watcher.security import mask_secret
from secret_watcher.validators import entropy_validator, regex_validator
from secret_watcher.validators.patterns import PATTERNS, Category

# Minimum combined confidence to surface a finding.
_MIN_CONFIDENCE = 0.30

# Extra patterns not in patterns.py — guard-specific (DB URLs, private keys, etc.)
_EXTRA_PATTERNS = [
    (re.compile(
        r"(postgres(?:ql)?|mysql|mongodb(?:\+srv)?|redis):\/\/[^:@\s]+:[^@\s]+@"
    ), "database_url", 0.90),
    (re.compile(r"redis:\/\/:[^@\s]+@"), "redis_url", 0.88),
    (re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----"), "private_key", 0.99),
    (re.compile(r"SG\.[A-Za-z0-9_-]{22}\.[A-Za-z0-9_-]{43}"), "sendgrid", 0.95),
    (re.compile(r"SK[0-9a-fA-F]{32}"), "twilio", 0.85),
]

# High-value categories: strong regex match alone → CRITICAL.
_HIGH_VALUE = {Category.AWS, Category.STRIPE, Category.OPENAI, Category.ANTHROPIC,
               Category.GITHUB, Category.GOOGLE, Category.AZURE}


def _extract_candidates(line: str) -> list[str]:
    """Extract candidate tokens from a diff line."""
    candidates = [line.strip()]
    # Value after = or :
    for sep in ("=", ":"):
        if sep in line:
            part = line.split(sep, 1)[1].strip().strip("\"'")
            if len(part) >= 12:
                candidates.append(part)
    # Quoted strings
    for m in re.finditer(r'["\']([^"\']{12,})["\']', line):
        candidates.append(m.group(1))
    return candidates


def _severity(category: str, confidence: float, matched: bool) -> Severity:
    if confidence >= 0.88 and matched:
        return Severity.CRITICAL
    if confidence >= 0.65 or (matched and category in _HIGH_VALUE):
        return Severity.HIGH
    if confidence >= 0.35:
        return Severity.MEDIUM
    return Severity.LOW


class SecretDetector:
    name = "SecretDetector"

    def scan(
        self, file_path: str, added_lines: list[tuple[int, str]]
    ) -> list[Finding]:
        findings: list[Finding] = []
        seen: set[str] = set()

        for line_num, line in added_lines:
            for candidate in _extract_candidates(line):
                # Check extra guard patterns first
                for pattern, category, base_conf in _EXTRA_PATTERNS:
                    if pattern.search(candidate):
                        key = f"{file_path}:{line_num}:{category}"
                        if key in seen:
                            continue
                        seen.add(key)
                        findings.append(Finding(
                            file_path=file_path,
                            line_number=line_num,
                            category=category,
                            severity=_severity(category, base_conf, True),
                            masked_preview=mask_secret(candidate[:60]),
                            detector_name=self.name,
                        ))

                # Run existing validators
                rr = regex_validator.validate(candidate)
                if rr.confidence < _MIN_CONFIDENCE:
                    continue

                er = entropy_validator.analyse(candidate)
                combined = rr.confidence * 0.7 + er.score * 0.3
                if combined < _MIN_CONFIDENCE:
                    continue

                key = f"{file_path}:{line_num}:{rr.category}"
                if key in seen:
                    continue
                seen.add(key)

                findings.append(Finding(
                    file_path=file_path,
                    line_number=line_num,
                    category=rr.category,
                    severity=_severity(rr.category, combined, rr.matched),
                    masked_preview=mask_secret(candidate),
                    detector_name=self.name,
                ))

        return findings

    def remediate(self, finding: Finding) -> Remediation:
        return get_remediation(finding.category)
```

- [ ] **Step 5: Run tests — confirm they pass**

```bash
pytest tests/test_guard_detector.py -v
```

Expected: `8 passed`

- [ ] **Step 6: Run full suite to check nothing broke**

```bash
pytest -q
```

Expected: all existing tests still pass.

- [ ] **Step 7: Commit**

```bash
git add secret_watcher/guard/detectors/ tests/test_guard_detector.py
git commit -m "feat(guard): add SecretDetector wrapping existing regex + entropy validators"
```

---

## Task 4: Git Diff Scanner

**Files:**
- Create: `secret_watcher/guard/scanner.py`
- Test: `tests/test_guard_scanner.py`

**Interfaces:**
- Consumes: `DETECTORS: list[Threat]` from `secret_watcher.guard.detectors`, `Finding` from `secret_watcher.guard.threat`
- Produces:
  - `get_staged_lines() -> dict[str, list[tuple[int, str]]]` — runs `git diff --cached`
  - `parse_diff(diff_text: str) -> dict[str, list[tuple[int, str]]]` — pure, testable
  - `scan_staged(detectors=None) -> list[Finding]` — full pipeline

- [ ] **Step 1: Write the failing tests**

```python
# tests/test_guard_scanner.py
from __future__ import annotations
import subprocess
import textwrap
from pathlib import Path
import pytest
from secret_watcher.guard.scanner import parse_diff, scan_staged
from secret_watcher.guard.detectors.secrets import SecretDetector


SAMPLE_DIFF = textwrap.dedent("""\
    diff --git a/.env b/.env
    index 0000000..1111111 100644
    --- /dev/null
    +++ b/.env
    @@ -0,0 +1,3 @@
    +DEBUG=true
    +STRIPE_KEY=STRIPE_TEST_KEY_PLACEHOLDER
    +NAME=Alice
    diff --git a/config.py b/config.py
    index 0000000..2222222 100644
    --- /dev/null
    +++ b/config.py
    @@ -0,0 +1,2 @@
    +# config
    +TOKEN=ghp_abcdefghijklmnopqrstuvwxyz123456789
""")


def test_parse_diff_extracts_files():
    result = parse_diff(SAMPLE_DIFF)
    assert ".env" in result
    assert "config.py" in result


def test_parse_diff_correct_line_numbers():
    result = parse_diff(SAMPLE_DIFF)
    # .env starts at line 1, three added lines
    assert result[".env"][0][0] == 1
    assert result[".env"][1][0] == 2
    assert result[".env"][2][0] == 3


def test_parse_diff_added_content():
    result = parse_diff(SAMPLE_DIFF)
    lines = [content for _, content in result[".env"]]
    assert "STRIPE_KEY=STRIPE_TEST_KEY_PLACEHOLDER" in lines


def test_parse_diff_skips_removed_lines():
    diff = textwrap.dedent("""\
        diff --git a/x.py b/x.py
        --- a/x.py
        +++ b/x.py
        @@ -1,1 +1,1 @@
        -old_line
        +new_line
    """)
    result = parse_diff(diff)
    assert all(content != "old_line" for _, content in result.get("x.py", []))


def test_scan_staged_detects_secrets_in_diff():
    staged = parse_diff(SAMPLE_DIFF)
    detector = SecretDetector()
    findings = []
    for file_path, lines in staged.items():
        findings.extend(detector.scan(file_path, lines))
    categories = [f.category for f in findings]
    assert "stripe" in categories
    assert "github" in categories


def test_scan_staged_no_git_raises_gracefully(tmp_path, monkeypatch):
    # scan_staged in a dir with no git should return [] not crash
    monkeypatch.chdir(tmp_path)
    result = scan_staged()
    assert result == []
```

- [ ] **Step 2: Run tests — confirm they fail**

```bash
pytest tests/test_guard_scanner.py -v
```

Expected: `ImportError: cannot import name 'parse_diff'`

- [ ] **Step 3: Implement `scanner.py`**

```python
# secret_watcher/guard/scanner.py
from __future__ import annotations

import re
import subprocess
from secret_watcher.guard.detectors import DETECTORS
from secret_watcher.guard.threat import Finding, Threat


def parse_diff(diff_text: str) -> dict[str, list[tuple[int, str]]]:
    """Parse `git diff --cached` output into {file: [(line_num, content), ...]}."""
    files: dict[str, list[tuple[int, str]]] = {}
    current_file: str | None = None
    current_line = 0

    for raw_line in diff_text.splitlines():
        if raw_line.startswith("+++ b/"):
            current_file = raw_line[6:]
            if current_file not in files:
                files[current_file] = []
        elif raw_line.startswith("@@ "):
            m = re.search(r"\+(\d+)", raw_line)
            if m:
                current_line = int(m.group(1))
        elif raw_line.startswith("+++") or raw_line.startswith("---"):
            continue
        elif raw_line.startswith("+") and current_file is not None:
            files[current_file].append((current_line, raw_line[1:]))
            current_line += 1
        elif not raw_line.startswith("-"):
            current_line += 1

    return files


def get_staged_lines() -> dict[str, list[tuple[int, str]]]:
    """Return added lines from the current git staging area."""
    result = subprocess.run(
        ["git", "diff", "--cached", "--unified=0"],
        capture_output=True,
        text=True,
    )
    if result.returncode != 0:
        return {}
    return parse_diff(result.stdout)


def scan_staged(detectors: list[Threat] | None = None) -> list[Finding]:
    """Scan staged lines with all registered detectors. Returns [] on any error."""
    try:
        staged = get_staged_lines()
    except Exception:
        return []

    active = detectors if detectors is not None else DETECTORS
    findings: list[Finding] = []
    for file_path, lines in staged.items():
        for detector in active:
            findings.extend(detector.scan(file_path, lines))
    return findings
```

- [ ] **Step 4: Run tests — confirm they pass**

```bash
pytest tests/test_guard_scanner.py -v
```

Expected: `6 passed`

- [ ] **Step 5: Run full suite**

```bash
pytest -q
```

- [ ] **Step 6: Commit**

```bash
git add secret_watcher/guard/scanner.py tests/test_guard_scanner.py
git commit -m "feat(guard): add git diff parser and scan_staged pipeline"
```

---

## Task 5: Rich UI

**Files:**
- Create: `secret_watcher/guard/ui.py`

**Interfaces:**
- Consumes: `Finding`, `Severity`, `Remediation` from `secret_watcher.guard.threat`, `get_remediation` from `secret_watcher.guard.remediation`
- Produces:
  - `render_findings(findings: list[Finding], console: Console) -> None` — prints severity table + remediation blocks
  - `render_clean(file_count: int, console: Console) -> None` — prints success line
  - `render_ai_offer(console: Console) -> bool` — prints AI scan offer, returns True if user said yes
  - `render_ai_key_hint(console: Console) -> None` — prints one-line tip about `set-key`

No tests for UI (Rich output is hard to unit test and changes often). Manual verification in Task 8.

- [ ] **Step 1: Implement `ui.py`**

```python
# secret_watcher/guard/ui.py
from __future__ import annotations

from rich.console import Console
from rich.panel import Panel
from rich.table import Table
from rich.text import Text

from secret_watcher.guard.remediation import get_remediation
from secret_watcher.guard.threat import Finding


def render_findings(findings: list[Finding], console: Console) -> None:
    """Print severity table and per-finding remediation panels."""
    table = Table(show_header=True, header_style="bold", box=None, padding=(0, 1))
    table.add_column("Severity", style="bold", width=10)
    table.add_column("File", style="cyan")
    table.add_column("Line", justify="right", width=5)
    table.add_column("Type")
    table.add_column("Preview", style="dim")

    for f in findings:
        table.add_row(
            Text(f.severity.value, style=f.severity.color),
            f.file_path,
            str(f.line_number),
            f.category.replace("_", " ").title(),
            f.masked_preview,
        )

    console.print()
    console.print(table)
    console.print()

    for f in findings:
        r = get_remediation(f.category)
        body = (
            f"[bold]{f.severity.value}[/bold] · {r.description} "
            f"([cyan]{f.file_path}:{f.line_number}[/cyan])\n"
            f"  [dim]Rotate    →[/dim]  {r.rotate_url}\n"
            f"  [dim]Gitignore →[/dim]  add: [yellow]{r.gitignore_rule}[/yellow]\n"
            f"  [dim]Use instead:[/dim] {r.safe_alternative}"
        )
        console.print(Panel(body, title="[bold red]Remediation[/bold red]", expand=False))

    count = len(findings)
    console.print(
        f"\n  [bold red]✖  Commit blocked[/bold red] ({count} finding{'s' if count != 1 else ''}).\n"
        "     Fix the issues above, then commit again.\n"
        "     [dim]Skip at your own risk:[/dim] git commit --no-verify\n"
    )


def render_clean(file_count: int, console: Console) -> None:
    console.print(
        f"\n  [bold green]✔[/bold green]  Secret Watcher Guard — "
        f"no secrets found in {file_count} staged file{'s' if file_count != 1 else ''}."
    )


def render_ai_offer(console: Console) -> bool:
    """Ask the user if they want a deeper AI scan. Returns True if yes."""
    console.print(
        "  [dim]Run deeper AI scan for edge cases?[/dim] [bold][y/N][/bold]: ",
        end="",
    )
    try:
        answer = input().strip().lower()
    except (EOFError, KeyboardInterrupt):
        return False
    return answer == "y"


def render_ai_key_hint(console: Console) -> None:
    console.print(
        "  [dim]↳  Tip: run[/dim] [bold]secretwatch guard set-key[/bold] "
        "[dim]to enable a deeper AI scan for edge cases.[/dim]"
    )
```

- [ ] **Step 2: Commit**

```bash
git add secret_watcher/guard/ui.py
git commit -m "feat(guard): add Rich terminal UI — findings table + remediation panels"
```

---

## Task 6: Hook Installer

**Files:**
- Create: `secret_watcher/guard/hook.py`
- Test: `tests/test_guard_hook.py`

**Interfaces:**
- Produces:
  - `install_hook(repo_root: Path | None = None) -> Path` — writes `.git/hooks/pre-commit`, returns path
  - `uninstall_hook(repo_root: Path | None = None) -> bool` — removes hook if it's ours, returns True if removed
  - `find_git_root() -> Path` — raises `RuntimeError` if not in a git repo

- [ ] **Step 1: Write the failing tests**

```python
# tests/test_guard_hook.py
from __future__ import annotations
import subprocess
import stat
from pathlib import Path
import pytest
from secret_watcher.guard.hook import install_hook, uninstall_hook, HOOK_CONTENT


@pytest.fixture
def git_repo(tmp_path):
    subprocess.run(["git", "init", str(tmp_path)], check=True, capture_output=True)
    return tmp_path


def test_install_hook_creates_file(git_repo):
    hook_path = install_hook(repo_root=git_repo)
    assert hook_path.exists()
    assert hook_path.read_text() == HOOK_CONTENT


def test_install_hook_is_executable(git_repo):
    hook_path = install_hook(repo_root=git_repo)
    assert hook_path.stat().st_mode & stat.S_IEXEC


def test_uninstall_hook_removes_our_hook(git_repo):
    install_hook(repo_root=git_repo)
    removed = uninstall_hook(repo_root=git_repo)
    assert removed is True
    assert not (git_repo / ".git" / "hooks" / "pre-commit").exists()


def test_uninstall_hook_leaves_foreign_hook(git_repo):
    hook_path = git_repo / ".git" / "hooks" / "pre-commit"
    hook_path.write_text("#!/bin/sh\necho 'other hook'\n")
    removed = uninstall_hook(repo_root=git_repo)
    assert removed is False
    assert hook_path.exists()


def test_uninstall_hook_no_hook_returns_false(git_repo):
    removed = uninstall_hook(repo_root=git_repo)
    assert removed is False
```

- [ ] **Step 2: Run tests — confirm they fail**

```bash
pytest tests/test_guard_hook.py -v
```

Expected: `ImportError: cannot import name 'install_hook'`

- [ ] **Step 3: Implement `hook.py`**

```python
# secret_watcher/guard/hook.py
from __future__ import annotations

import stat
import subprocess
from pathlib import Path

HOOK_CONTENT = "#!/bin/sh\nsecretwatch guard scan\n"


def find_git_root() -> Path:
    result = subprocess.run(
        ["git", "rev-parse", "--show-toplevel"],
        capture_output=True,
        text=True,
    )
    if result.returncode != 0:
        raise RuntimeError("Not inside a git repository.")
    return Path(result.stdout.strip())


def install_hook(repo_root: Path | None = None) -> Path:
    root = repo_root or find_git_root()
    hook_path = root / ".git" / "hooks" / "pre-commit"
    hook_path.parent.mkdir(parents=True, exist_ok=True)
    hook_path.write_text(HOOK_CONTENT)
    current = hook_path.stat().st_mode
    hook_path.chmod(current | stat.S_IEXEC | stat.S_IXGRP | stat.S_IXOTH)
    return hook_path


def uninstall_hook(repo_root: Path | None = None) -> bool:
    root = repo_root or find_git_root()
    hook_path = root / ".git" / "hooks" / "pre-commit"
    if not hook_path.exists():
        return False
    if hook_path.read_text() != HOOK_CONTENT:
        return False
    hook_path.unlink()
    return True
```

- [ ] **Step 4: Run tests — confirm they pass**

```bash
pytest tests/test_guard_hook.py -v
```

Expected: `5 passed`

- [ ] **Step 5: Run full suite**

```bash
pytest -q
```

- [ ] **Step 6: Commit**

```bash
git add secret_watcher/guard/hook.py tests/test_guard_hook.py
git commit -m "feat(guard): add hook installer/uninstaller with executable bit and ownership check"
```

---

## Task 7: AI Scan (Optional Deeper Scan)

**Files:**
- Create: `secret_watcher/guard/ai_scan.py`

**Interfaces:**
- Produces:
  - `set_api_key(key: str) -> None` — stores key in system keychain via `keyring`
  - `get_api_key() -> str | None` — retrieves stored key
  - `run_ai_scan(staged: dict[str, list[tuple[int, str]]], console: Console) -> list[Finding]` — calls OpenAI, returns findings

No unit tests (requires live API). Integration is verified manually in Task 8.

- [ ] **Step 1: Add `keyring` to `pyproject.toml`**

Open `pyproject.toml` and add `"keyring>=24"` to the `dependencies` list:

```toml
dependencies = [
    "typer>=0.12",
    "rich>=13.7",
    "sqlalchemy>=2.0",
    "pydantic>=2.6",
    "pydantic-settings>=2.2",
    "jinja2>=3.1",
    "httpx>=0.27",
    "keyring>=24",
]
```

- [ ] **Step 2: Install updated deps**

```bash
pip install -e ".[dev]"
```

Expected: keyring installs without error.

- [ ] **Step 3: Implement `ai_scan.py`**

```python
# secret_watcher/guard/ai_scan.py
from __future__ import annotations

import json

import httpx
import keyring

from rich.console import Console

from secret_watcher.guard.threat import Finding, Severity

_SERVICE = "secret-watcher-guard"
_ACCOUNT = "openai-api-key"
_MODEL = "gpt-4o-mini"
_MAX_LINES = 300  # cap lines sent to the LLM


def set_api_key(key: str) -> None:
    keyring.set_password(_SERVICE, _ACCOUNT, key)


def get_api_key() -> str | None:
    return keyring.get_password(_SERVICE, _ACCOUNT)


def _build_prompt(staged: dict[str, list[tuple[int, str]]]) -> str:
    lines_block = []
    total = 0
    for file_path, lines in staged.items():
        for line_num, content in lines:
            if total >= _MAX_LINES:
                break
            lines_block.append(f"{file_path}:{line_num}: {content}")
            total += 1
    joined = "\n".join(lines_block)
    return (
        "You are a security expert reviewing staged git changes for leaked secrets. "
        "Look for API keys, passwords, tokens, private keys, database URLs with credentials, "
        "or any other sensitive values that should NOT be committed.\n\n"
        "For each finding return a JSON object with fields: "
        "file_path (str), line_number (int), category (str), severity (CRITICAL|HIGH|MEDIUM|LOW), "
        "description (str). Return a JSON array. If nothing found return [].\n\n"
        f"Staged changes:\n{joined}"
    )


def run_ai_scan(
    staged: dict[str, list[tuple[int, str]]],
    console: Console,
    timeout: int = 20,
) -> list[Finding]:
    api_key = get_api_key()
    if not api_key:
        return []

    console.print("  [dim]Running AI deeper scan...[/dim]")

    try:
        response = httpx.post(
            "https://api.openai.com/v1/chat/completions",
            headers={"Authorization": f"Bearer {api_key}", "Content-Type": "application/json"},
            json={
                "model": _MODEL,
                "messages": [{"role": "user", "content": _build_prompt(staged)}],
                "temperature": 0,
            },
            timeout=timeout,
        )
        response.raise_for_status()
    except Exception as exc:
        console.print(f"  [dim yellow]AI scan skipped: {exc}[/dim yellow]")
        return []

    try:
        content = response.json()["choices"][0]["message"]["content"]
        raw = json.loads(content)
    except Exception:
        console.print("  [dim yellow]AI scan: could not parse response.[/dim yellow]")
        return []

    findings: list[Finding] = []
    for item in raw:
        try:
            findings.append(Finding(
                file_path=item["file_path"],
                line_number=int(item["line_number"]),
                category=item.get("category", "unknown"),
                severity=Severity(item.get("severity", "MEDIUM")),
                masked_preview=f"[AI] {item.get('description', '')[:60]}",
                detector_name="AIScanner",
            ))
        except (KeyError, ValueError):
            continue

    return findings
```

- [ ] **Step 4: Commit**

```bash
git add secret_watcher/guard/ai_scan.py pyproject.toml
git commit -m "feat(guard): add optional OpenAI deeper scan with keyring key storage"
```

---

## Task 8: CLI Integration

**Files:**
- Modify: `secret_watcher/cli/main.py` (add `guard` sub-app — lines added after existing `stats` command)

**Interfaces:**
- Consumes: all `guard/` modules
- Produces: `secretwatch guard install|uninstall|scan|set-key` commands

- [ ] **Step 1: Add imports and guard sub-app to `cli/main.py`**

At the top of `cli/main.py`, after the existing imports, add:

```python
from ..guard.hook import find_git_root, install_hook, uninstall_hook
from ..guard.scanner import get_staged_lines, scan_staged
from ..guard.ui import render_ai_key_hint, render_ai_offer, render_clean, render_findings
from ..guard.ai_scan import get_api_key, run_ai_scan, set_api_key
from ..guard.threat import Severity
```

After the `stats` command (before `if __name__ == "__main__":`) add:

```python
# ---------------------------------------------------------------------------
# Guard sub-app
# ---------------------------------------------------------------------------
guard_app = typer.Typer(
    name="guard",
    help="Pre-commit secret scanner — install a git hook and scan staged files.",
)
app.add_typer(guard_app)


@guard_app.command("install")
def guard_install() -> None:
    """Install the pre-commit hook in the current git repository."""
    try:
        path = install_hook()
        console.print(f"[green]Hook installed at {path}[/green]")
        console.print("  Every [bold]git commit[/bold] will now scan staged files for secrets.")
    except RuntimeError as exc:
        console.print(f"[red]{exc}[/red]")
        raise typer.Exit(code=1)


@guard_app.command("uninstall")
def guard_uninstall() -> None:
    """Remove the pre-commit hook installed by Secret Watcher Guard."""
    try:
        removed = uninstall_hook()
    except RuntimeError as exc:
        console.print(f"[red]{exc}[/red]")
        raise typer.Exit(code=1)
    if removed:
        console.print("[green]Hook removed.[/green]")
    else:
        console.print("[dim]No Secret Watcher Guard hook found (nothing removed).[/dim]")


@guard_app.command("scan")
def guard_scan(
    min_severity: str = typer.Option(
        "HIGH",
        "--min-severity",
        help="Minimum severity to block commit: LOW, MEDIUM, HIGH, CRITICAL.",
    ),
) -> None:
    """Scan staged files for secrets. Called automatically by the pre-commit hook."""
    try:
        threshold = Severity(min_severity.upper())
    except ValueError:
        console.print(f"[red]Invalid severity '{min_severity}'. Use LOW/MEDIUM/HIGH/CRITICAL.[/red]")
        raise typer.Exit(code=1)

    _severity_order = [Severity.LOW, Severity.MEDIUM, Severity.HIGH, Severity.CRITICAL]

    staged = get_staged_lines()
    file_count = len(staged)

    findings = scan_staged()
    blocking = [
        f for f in findings
        if _severity_order.index(f.severity) >= _severity_order.index(threshold)
    ]

    if blocking:
        render_findings(blocking, console)
        raise typer.Exit(code=1)

    render_clean(file_count, console)

    # Offer AI scan only when clean
    if get_api_key():
        if render_ai_offer(console):
            ai_findings = run_ai_scan(staged, console)
            ai_blocking = [
                f for f in ai_findings
                if _severity_order.index(f.severity) >= _severity_order.index(threshold)
            ]
            if ai_blocking:
                render_findings(ai_blocking, console)
                raise typer.Exit(code=1)
            console.print("  [green]AI scan clean — commit proceeding.[/green]")
    else:
        render_ai_key_hint(console)


@guard_app.command("set-key")
def guard_set_key(
    key: str = typer.Argument(..., help="Your OpenAI API key (sk-proj-...)"),
) -> None:
    """Store an OpenAI API key for the optional AI deeper scan."""
    set_api_key(key)
    console.print("[green]API key stored in system keychain.[/green]")
    console.print("  The deeper AI scan will now be offered after clean local scans.")
```

- [ ] **Step 2: Verify CLI wiring works**

```bash
secretwatch guard --help
```

Expected output contains: `install`, `uninstall`, `scan`, `set-key`

```bash
secretwatch guard install
```

Expected: `Hook installed at .../secret_watcher/.git/hooks/pre-commit`

```bash
secretwatch guard uninstall
```

Expected: `Hook removed.`

- [ ] **Step 3: Manual end-to-end test**

```bash
# Stage a file with a fake Stripe key pattern
echo "STRIPE_KEY=STRIPE_TEST_KEY_PLACEHOLDER" > /tmp/test_secret.env
cd /Users/salescode/development/secret_watcher
git add /tmp/test_secret.env 2>/dev/null || true

# Run scan directly
secretwatch guard scan
```

Expected: Rich table showing CRITICAL finding for Stripe key, commit blocked message.

- [ ] **Step 4: Run full test suite**

```bash
pytest -q
```

Expected: all tests pass.

- [ ] **Step 5: Commit**

```bash
git add secret_watcher/cli/main.py
git commit -m "feat(guard): wire guard sub-app into CLI — install/uninstall/scan/set-key commands"
```

---

## Task 9: Package Config + pre-commit Framework Integration

**Files:**
- Create: `.pre-commit-hooks.yaml` (repo root)

**Interfaces:** None — this is pure configuration.

- [ ] **Step 1: Create `.pre-commit-hooks.yaml`**

```yaml
# .pre-commit-hooks.yaml
- id: secretwatch-guard
  name: Secret Watcher Guard
  description: Scan staged files for leaked secrets and block the commit if any are found.
  entry: secretwatch guard scan
  language: python
  stages: [pre-commit]
  pass_filenames: false
```

- [ ] **Step 2: Verify the file is valid YAML**

```bash
python -c "import yaml; yaml.safe_load(open('.pre-commit-hooks.yaml'))" && echo "YAML OK"
```

Expected: `YAML OK`

- [ ] **Step 3: Run full suite one final time**

```bash
pytest -q
```

Expected: all tests pass, no warnings about missing modules.

- [ ] **Step 4: Final commit**

```bash
git add .pre-commit-hooks.yaml
git commit -m "feat(guard): add .pre-commit-hooks.yaml for pre-commit framework integration"
```

---

## Self-Review

**Spec coverage check:**

| Spec requirement | Covered by |
|---|---|
| `secretwatch guard install` | Task 8 |
| `secretwatch guard uninstall` | Task 8 |
| `secretwatch guard scan` | Task 8 |
| `secretwatch guard set-key` | Task 8 |
| `.pre-commit-hooks.yaml` | Task 9 |
| Rich severity table | Task 5 |
| Masked secret preview | Task 3 (`mask_secret`) |
| Per-category remediation (14 types) | Task 2 |
| Threat Protocol for future detectors | Task 1 |
| LLM scan only when clean | Task 8 (`guard_scan`) |
| LLM scan only when API key set | Task 7 + Task 8 |
| API key in system keychain | Task 7 |
| `keyring>=24` dependency | Task 7 |
| Never raw secrets in output | Task 3 |
| exit(1) on blocking finding | Task 8 |
| exit(0) when clean | Task 8 |

All spec requirements covered. No gaps.
