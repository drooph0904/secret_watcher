# Secret Watcher Guard — Design Spec
**Date:** 2026-06-19
**Status:** Approved

---

## Overview

Add a `guard` module to the existing `secret_watcher` package that intercepts `git commit`, scans staged files for secrets and security threats, blocks the commit if anything is found, and shows a Rich terminal UX with per-category remediation advice. An optional LLM deeper scan is offered only when the hardcoded scan passes clean.

This is Approach A: extend the existing package — no new package, no restructuring. The existing regex and entropy validators become the detection engine.

---

## Goals

- Zero-friction install: `pip install open-source-secret-watcher` → `secretwatch guard install` → done
- No API key required for core functionality
- Commit latency under 1 second (no network in the blocking path)
- Hardcoded remediation for well-known secret types (covers ~95% of real cases)
- Plug-in Threat protocol so future detectors (hardcoded passwords, insecure configs, etc.) add without touching core
- Optional LLM deeper scan offered only on a clean result, never blocks the commit path

---

## Non-Goals

- Scanning git history (only staged diff is scanned)
- Active verification of whether a secret is still valid
- Storing or logging raw secrets
- Automatic rotation of secrets

---

## Architecture

A new `secret_watcher/guard/` module is added. All existing code is untouched.

```
secret_watcher/
├── guard/
│   ├── __init__.py
│   ├── scanner.py           # git diff --cached → added lines per file
│   ├── threat.py            # Threat protocol + Finding + Remediation dataclasses
│   ├── detectors/
│   │   ├── __init__.py
│   │   └── secrets.py       # SecretDetector — wraps existing regex + entropy validators
│   ├── remediation.py       # category → Remediation(rotate_url, gitignore_rule, safe_alternative)
│   ├── ai_scan.py           # optional LLM deeper scan (OpenAI)
│   └── ui.py                # Rich terminal output (table + remediation blocks)
├── cli/
│   └── main.py              # adds `secretwatch guard` command group
...
.pre-commit-hooks.yaml        # repo root — pre-commit framework integration
```

### New CLI commands

```
secretwatch guard install     # writes .git/hooks/pre-commit in current repo
secretwatch guard uninstall   # removes the hook
secretwatch guard scan        # what the hook calls; runnable manually too
secretwatch guard set-key     # store OpenAI API key for optional AI scan
```

---

## Threat Protocol

The plug-in interface that makes future detectors trivial to add:

```python
class Threat(Protocol):
    name: str
    def scan(self, file_path: str, added_lines: list[str]) -> list[Finding]: ...
    def remediate(self, finding: Finding) -> Remediation: ...
```

`Finding` dataclass fields: `file_path`, `line_number`, `category`, `severity` (CRITICAL/HIGH/MEDIUM/LOW), `masked_preview`, `detector_name`.

`Remediation` dataclass fields: `rotate_url`, `gitignore_rule`, `safe_alternative`, `description`.

Today: one detector ships — `SecretDetector` (wraps existing `regex_validator` + `entropy_validator`).

Future detectors drop into `guard/detectors/` and register themselves — no changes to scanner or UI.

---

## Detection Engine

`scanner.py` runs `git diff --cached --unified=0` and extracts only **added lines** (lines starting with `+`, excluding the `+++` header) per file. Each file's added lines are passed to every registered `Threat` detector. Results are collected into a list of `Finding` objects.

The existing `secret_watcher/validators/regex_validator.py` and `entropy_validator.py` are called directly — no duplication.

---

## Remediation Lookup Table

`remediation.py` is a static lookup: `category (str) → Remediation`. Categories match those already defined in `validators/patterns.py`.

| Category | Rotate URL | Gitignore rule | Safe alternative |
|---|---|---|---|
| Stripe live key | dashboard.stripe.com/apikeys | `.env` | `STRIPE_SECRET_KEY` env var |
| AWS Access Key | console.aws.amazon.com/iam/security-credentials | file containing key | `~/.aws/credentials` or env var |
| GitHub token | github.com/settings/tokens | file containing token | `GITHUB_TOKEN` env var |
| OpenAI API key | platform.openai.com/api-keys | `.env` | `OPENAI_API_KEY` env var |
| Google service account | console.cloud.google.com/iam-admin/serviceaccounts | `*.json` | `GOOGLE_APPLICATION_CREDENTIALS` env var |
| Database URL | DB console (provider-specific) | file containing URL | `DATABASE_URL` env var |
| Redis URL with password | Redis config | file containing URL | `REDIS_URL` env var |
| JWT secret | Rotate + invalidate all tokens | config file | `SECRET_KEY` env var |
| RSA/SSH private key | Generate new keypair | `*.pem *.key id_rsa` | Never commit; reference by path |
| Slack token/webhook | api.slack.com/apps | file containing token | `SLACK_BOT_TOKEN` env var |
| SendGrid API key | app.sendgrid.com/settings/api_keys | `.env` | `SENDGRID_API_KEY` env var |
| Twilio credentials | console.twilio.com/user/api-keys | `.env` | `TWILIO_AUTH_TOKEN` env var |
| Generic API key | Provider dashboard | file containing key | env var |
| Unknown | — | file containing value | env var + .gitignore |

---

## UX Flow

### Threats found (commit blocked)

```
╭──────────────────────────────────────────────────────────────╮
│  Secret Watcher Guard  •  scanning 3 staged files...        │
╰──────────────────────────────────────────────────────────────╯

  Severity   File               Line  Type               Preview
  ──────────────────────────────────────────────────────────────
  CRITICAL   .env                4    Stripe live key    sk_live_aBc…z4
  HIGH       config/settings.py  12   AWS Access Key     AKIA…MPLE

╭──────────────────────────────────────────────────────────────╮
│  Remediation                                                 │
├──────────────────────────────────────────────────────────────┤
│  CRITICAL · Stripe live key (.env:4)                        │
│    Rotate    →  dashboard.stripe.com/apikeys                │
│    Gitignore →  add: .env                                   │
│    Use instead: STRIPE_SECRET_KEY env var                   │
│                                                              │
│  HIGH · AWS Access Key (config/settings.py:12)              │
│    Rotate    →  console.aws.amazon.com/iam/security-credentials│
│    Gitignore →  add: config/settings.py                     │
│    Use instead: AWS_ACCESS_KEY_ID + AWS_SECRET_ACCESS_KEY   │
╰──────────────────────────────────────────────────────────────╯

  ✖  Commit blocked (2 CRITICAL/HIGH findings).
     Fix the issues above, then commit again.
     Skip at your own risk: git commit --no-verify
```

### Clean — no API key configured

```
  ✔  Secret Watcher Guard — no secrets found in 3 staged files.
  ↳  Tip: run `secretwatch guard set-key` to enable deeper AI scan for edge cases.
```

### Clean — API key configured

```
  ✔  Secret Watcher Guard — no secrets found in 3 staged files.
  Run deeper AI scan for edge cases? [y/N]:
```

- **N (default):** commit proceeds immediately, exit(0)
- **Y:** LLM scan runs on staged content
  - Clean → commit proceeds, exit(0)
  - Flagged → Rich output with AI-generated remediation, exit(1), commit blocked

---

## Complete Data Flow

```
git commit
    │
    ▼
secretwatch guard scan
    │
    ├── git diff --cached → added lines per file
    ├── SecretDetector (regex + entropy, pure Python, <1s)
    │
    ├── THREATS FOUND?
    │   ├── YES → Rich table + hardcoded remediation → exit(1) [commit blocked]
    │   │
    │   └── NO  → "✔ No secrets found"
    │               │
    │               └── API key set?
    │                   ├── NO  → tip hint → exit(0) [commit proceeds]
    │                   └── YES → "Run deeper AI scan? [y/N]"
    │                             ├── N → exit(0) [commit proceeds]
    │                             └── Y → LLM scan
    │                                     ├── CLEAN   → exit(0) [commit proceeds]
    │                                     └── FLAGGED → Rich output + AI remediation
    │                                                   exit(1) [commit blocked]
```

---

## Hook Installation

### `secretwatch guard install`

Writes `.git/hooks/pre-commit` in the current working directory's repo:

```bash
#!/bin/sh
secretwatch guard scan
```

Makes it executable (`chmod +x`). Fails gracefully if not inside a git repo.

### `.pre-commit-hooks.yaml` (repo root)

```yaml
- id: secretwatch-guard
  name: Secret Watcher Guard
  entry: secretwatch guard scan
  language: python
  stages: [pre-commit]
  pass_filenames: false
```

Teams using the `pre-commit` framework add to their `.pre-commit-config.yaml`:

```yaml
repos:
  - repo: https://github.com/drooph0904/secret_watcher
    rev: v0.2.0
    hooks:
      - id: secretwatch-guard
```

---

## Configuration

New `[guard]` section in `config.toml`:

```toml
[guard]
min_severity = "HIGH"     # LOW/MEDIUM/HIGH/CRITICAL — only block at this severity+
scan_timeout_seconds = 10 # max time for the AI scan before it times out
```

API key stored via `secretwatch guard set-key` in the system keychain (using `keyring` library) — never in `config.toml`.

---

## Future Detectors (examples)

Each drops into `guard/detectors/` and implements `Threat`:

- `HardcodedPasswordDetector` — finds `password = "..."` patterns in code
- `InsecureConfigDetector` — flags `DEBUG=True` in production configs, `ALLOWED_HOSTS = ["*"]`
- `PrivateKeyFileDetector` — flags `.pem`, `.p12`, `.pfx` files being staged
- `DotEnvDetector` — flags `.env` files being staged directly

---

## Dependencies Added

- `keyring>=24` — secure API key storage (system keychain)

No other new dependencies. The LLM scan uses `httpx` (already in dependencies) to call the OpenAI API directly.

---

## Testing

- Unit tests for `SecretDetector` against known-bad and known-safe strings
- Unit test for `remediation.py` — every category returns a complete `Remediation`
- Integration test for `scanner.py` using a fake git diff output
- Integration test for the full `guard scan` command using a temp git repo with staged secrets — assert exit(1) and correct output
- Test that no raw secret appears in any output (masked preview only)
