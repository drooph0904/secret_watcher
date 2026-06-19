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
