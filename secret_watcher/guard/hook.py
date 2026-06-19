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
