from __future__ import annotations

import json

import httpx
import keyring

from rich.console import Console

from secret_watcher.guard.threat import Finding, Severity

_SERVICE = "secret-watcher-guard"
_ACCOUNT = "openai-api-key"
_MODEL = "gpt-4o-mini"
_MAX_LINES = 300  # cap lines sent to the LLM


def set_api_key(key: str) -> None:
    keyring.set_password(_SERVICE, _ACCOUNT, key)


def get_api_key() -> str | None:
    return keyring.get_password(_SERVICE, _ACCOUNT)


def _build_prompt(staged: dict[str, list[tuple[int, str]]]) -> str:
    lines_block = []
    total = 0
    for file_path, lines in staged.items():
        for line_num, content in lines:
            if total >= _MAX_LINES:
                break
            lines_block.append(f"{file_path}:{line_num}: {content}")
            total += 1
    joined = "\n".join(lines_block)
    return (
        "You are a security expert reviewing staged git changes for leaked secrets. "
        "Look for API keys, passwords, tokens, private keys, database URLs with credentials, "
        "or any other sensitive values that should NOT be committed.\n\n"
        "For each finding return a JSON object with fields: "
        "file_path (str), line_number (int), category (str), severity (CRITICAL|HIGH|MEDIUM|LOW), "
        "description (str). Return a JSON array. If nothing found return [].\n\n"
        f"Staged changes:\n{joined}"
    )


def run_ai_scan(
    staged: dict[str, list[tuple[int, str]]],
    console: Console,
    timeout: int = 20,
) -> list[Finding]:
    api_key = get_api_key()
    if not api_key:
        return []

    console.print("  [dim]Running AI deeper scan...[/dim]")

    try:
        response = httpx.post(
            "https://api.openai.com/v1/chat/completions",
            headers={"Authorization": f"Bearer {api_key}", "Content-Type": "application/json"},
            json={
                "model": _MODEL,
                "messages": [{"role": "user", "content": _build_prompt(staged)}],
                "temperature": 0,
            },
            timeout=timeout,
        )
        response.raise_for_status()
    except Exception as exc:
        console.print(f"  [dim yellow]AI scan skipped: {exc}[/dim yellow]")
        return []

    try:
        content = response.json()["choices"][0]["message"]["content"]
        raw = json.loads(content)
    except Exception:
        console.print("  [dim yellow]AI scan: could not parse response.[/dim yellow]")
        return []

    findings: list[Finding] = []
    for item in raw:
        try:
            findings.append(Finding(
                file_path=item["file_path"],
                line_number=int(item["line_number"]),
                category=item.get("category", "unknown"),
                severity=Severity(item.get("severity", "MEDIUM")),
                masked_preview=f"[AI] {item.get('description', '')[:60]}",
                detector_name="AIScanner",
            ))
        except (KeyError, ValueError):
            continue

    return findings
