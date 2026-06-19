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
