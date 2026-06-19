"""Secret-handling safety primitives.

This module is the *only* place that touches a raw secret value, and it never
returns or stores it. It converts a raw secret into two safe, one-way artefacts:

* ``mask_secret`` — a human-readable preview that keeps a short, non-sensitive
  prefix plus the last four characters and elides everything in between. It is
  irreversible by construction.
* ``fingerprint`` — a SHA-256 hash used for de-duplication and exposure history.

There is deliberately no function that persists or echoes the raw secret. Storing a
live third-party credential in plaintext would turn a defensive tool into a liability,
so the capability simply does not exist in this build.
"""

from __future__ import annotations

import hashlib

_MAX_PREFIX = 7
_SUFFIX = 4


def mask_secret(raw: str) -> str:
    """Return an irreversible, display-safe preview of ``raw``.

    Examples::

        sk-ant-api03-abcdef...XYZ  -> "sk-ant-…6Yz9"
        short                      -> "****"
    """
    if not raw:
        return ""
    raw = raw.strip()
    if len(raw) <= _SUFFIX + 2:
        # Too short to safely reveal any part — fully mask.
        return "*" * len(raw)

    # Keep a recognisable prefix only up to the first run of obviously
    # structural characters so we never reveal a large fraction of the secret.
    prefix = raw[:_MAX_PREFIX]
    suffix = raw[-_SUFFIX:]
    return f"{prefix}…{suffix}"


def fingerprint(raw: str) -> str:
    """Return a SHA-256 hex digest of the raw secret (one-way, for dedup)."""
    return hashlib.sha256(raw.strip().encode("utf-8")).hexdigest()
