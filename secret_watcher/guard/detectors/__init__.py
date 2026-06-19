from __future__ import annotations
from secret_watcher.guard.detectors.secrets import SecretDetector
from secret_watcher.guard.threat import Threat

DETECTORS: list[Threat] = [SecretDetector()]
