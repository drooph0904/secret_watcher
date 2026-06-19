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
    # Broader GitHub token coverage (patterns.py requires 36+ chars after prefix; cover 30+)
    (re.compile(r"gh[pousr]_[A-Za-z0-9]{30,}"), Category.GITHUB, 0.93),
]

# High-value categories: strong regex match alone → CRITICAL.
_HIGH_VALUE = {Category.AWS, Category.STRIPE, Category.OPENAI, Category.ANTHROPIC,
               Category.GITHUB, Category.GOOGLE, Category.AZURE}


def _extract_candidates(line: str) -> list[str]:
    """Extract candidate tokens from a diff line.

    Value-extracted candidates come first so findings reference the secret
    value rather than the full key=value line (important for masked_preview).
    """
    candidates: list[str] = []
    # Value after = or : (most specific — list first)
    for sep in ("=", ":"):
        if sep in line:
            part = line.split(sep, 1)[1].strip().strip("\"'")
            if len(part) >= 12:
                candidates.append(part)
    # Quoted strings
    for m in re.finditer(r'["\']([^"\']{12,})["\']', line):
        candidates.append(m.group(1))
    # Full line last (least specific fallback)
    candidates.append(line.strip())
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
                # If format matched, always proceed (even if confidence was
                # discounted because the value looks like a placeholder).
                if rr.confidence < _MIN_CONFIDENCE and not rr.matched:
                    continue

                er = entropy_validator.analyse(candidate)
                combined = rr.confidence * 0.7 + er.score * 0.3
                # Always surface format matches; only skip weak/unmatched ones.
                if combined < _MIN_CONFIDENCE and not rr.matched:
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
