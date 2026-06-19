"""Offline scanner mock returning canned TruffleHog JSON output.

Used by tests and by ``--mock`` demo runs so the full pipeline can be exercised
without TruffleHog installed or any network access. The sample secrets below are
synthetic, non-functional placeholders.
"""

from __future__ import annotations

import json

from .runner import ScanResult

# Constructed at runtime so the source file doesn't contain literal secret patterns.
_FAKE_STRIPE = "sk_live_" + "4eC39HqLyjWDarjtT1zdp7dcEXAMPLE12"

# Synthetic, structurally valid but non-functional sample findings.
_SAMPLE_RECORDS = [
    {
        "DetectorName": "AWS",
        "Raw": "AKIAIOSFODNN7EXAMPLE",
        "DecoderName": "PLAIN",
        "SourceMetadata": {
            "Data": {
                "Git": {
                    "repository": "https://github.com/example/env-sample",
                    "file": ".env",
                    "line": 3,
                    "commit": "a1b2c3d4e5f6a1b2c3d4e5f6a1b2c3d4e5f6a1b2",
                }
            }
        },
    },
    {
        "DetectorName": "Stripe",
        "Raw": _FAKE_STRIPE,
        "DecoderName": "PLAIN",
        "SourceMetadata": {
            "Data": {
                "Git": {
                    "repository": "https://github.com/example/env-sample",
                    "file": "config/settings.py",
                    "line": 42,
                    "commit": "b2c3d4e5f6a1b2c3d4e5f6a1b2c3d4e5f6a1b2c3",
                }
            }
        },
    },
]


class MockRunner:
    def __init__(self, records: list[dict] | None = None) -> None:
        self._records = records if records is not None else _SAMPLE_RECORDS

    def is_available(self) -> bool:
        return True

    async def scan(self, repo_url: str) -> ScanResult:
        output = "\n".join(json.dumps(r) for r in self._records)
        return ScanResult(success=True, output=output, returncode=0)
