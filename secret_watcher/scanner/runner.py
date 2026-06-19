"""TruffleHog CLI execution.

Wraps the official TruffleHog v3 binary, invoked in ``git`` mode against a public
repository URL with JSON output. TruffleHog clones and scans the repo itself; this
module only launches the process, enforces a timeout, and captures stdout.

The ``Scanner`` protocol lets the rest of the system depend on an interface, so tests
substitute :class:`~secret_watcher.scanner.mock_runner.MockRunner` and run offline.
"""

from __future__ import annotations

import asyncio
import logging
import shutil
from dataclasses import dataclass
from typing import Protocol

from ..config.settings import ScannerSettings

logger = logging.getLogger(__name__)


@dataclass(slots=True)
class ScanResult:
    success: bool
    output: str = ""
    error: str = ""
    returncode: int | None = None


class Scanner(Protocol):
    async def scan(self, repo_url: str) -> ScanResult:
        ...


class TruffleHogRunner:
    def __init__(self, settings: ScannerSettings) -> None:
        self._settings = settings

    def is_available(self) -> bool:
        """True if the configured TruffleHog binary can be located."""
        return shutil.which(self._settings.trufflehog_path) is not None

    async def scan(self, repo_url: str) -> ScanResult:
        if not self.is_available():
            return ScanResult(
                success=False,
                error=(
                    f"TruffleHog binary '{self._settings.trufflehog_path}' not found "
                    "on PATH. Install it or set scanner.trufflehog_path."
                ),
            )

        cmd = [
            self._settings.trufflehog_path,
            "git",
            repo_url,
            "--json",
            "--no-update",
        ]
        logger.info("Scanning %s", repo_url)
        try:
            proc = await asyncio.create_subprocess_exec(
                *cmd,
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.PIPE,
            )
            stdout, stderr = await asyncio.wait_for(
                proc.communicate(), timeout=self._settings.scan_timeout_seconds
            )
        except asyncio.TimeoutError:
            logger.error("Scan timed out for %s", repo_url)
            return ScanResult(success=False, error="scan timed out")
        except OSError as exc:
            logger.error("Failed to launch TruffleHog: %s", exc)
            return ScanResult(success=False, error=str(exc))

        out = stdout.decode("utf-8", errors="replace")
        err = stderr.decode("utf-8", errors="replace")
        # TruffleHog exits 0 on success even when secrets are found (we don't use
        # --fail). A non-zero code with no JSON usually means a real error.
        success = proc.returncode == 0 or bool(out.strip())
        return ScanResult(
            success=success, output=out, error=err, returncode=proc.returncode
        )
