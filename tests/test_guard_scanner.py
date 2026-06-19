from __future__ import annotations
import subprocess
import textwrap
from pathlib import Path
import pytest
from secret_watcher.guard.scanner import parse_diff, scan_staged
from secret_watcher.guard.detectors.secrets import SecretDetector

_STRIPE = "sk_live_" + "abcdefghijklmnopqrstuvwx"

SAMPLE_DIFF = textwrap.dedent(f"""\
    diff --git a/.env b/.env
    index 0000000..1111111 100644
    --- /dev/null
    +++ b/.env
    @@ -0,0 +1,3 @@
    +DEBUG=true
    +STRIPE_KEY={_STRIPE}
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
    assert any(_STRIPE in content for content in lines)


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
