from __future__ import annotations

from rich.console import Console
from rich.panel import Panel
from rich.table import Table
from rich.text import Text

from secret_watcher.guard.remediation import get_remediation
from secret_watcher.guard.threat import Finding


def render_findings(findings: list[Finding], console: Console) -> None:
    """Print severity table and per-finding remediation panels."""
    table = Table(show_header=True, header_style="bold", box=None, padding=(0, 1))
    table.add_column("Severity", style="bold", width=10)
    table.add_column("File", style="cyan")
    table.add_column("Line", justify="right", width=5)
    table.add_column("Type")
    table.add_column("Preview", style="dim")

    for f in findings:
        table.add_row(
            Text(f.severity.value, style=f.severity.color),
            f.file_path,
            str(f.line_number),
            f.category.replace("_", " ").title(),
            f.masked_preview,
        )

    console.print()
    console.print(table)
    console.print()

    for f in findings:
        r = get_remediation(f.category)
        body = (
            f"[bold]{f.severity.value}[/bold] · {r.description} "
            f"([cyan]{f.file_path}:{f.line_number}[/cyan])\n"
            f"  [dim]Rotate    →[/dim]  {r.rotate_url}\n"
            f"  [dim]Gitignore →[/dim]  add: [yellow]{r.gitignore_rule}[/yellow]\n"
            f"  [dim]Use instead:[/dim] {r.safe_alternative}"
        )
        console.print(Panel(body, title="[bold red]Remediation[/bold red]", expand=False))

    count = len(findings)
    console.print(
        f"\n  [bold red]✖  Commit blocked[/bold red] ({count} finding{'s' if count != 1 else ''}).\n"
        "     Fix the issues above, then commit again.\n"
        "     [dim]Skip at your own risk:[/dim] git commit --no-verify\n"
    )


def render_clean(file_count: int, console: Console) -> None:
    console.print(
        f"\n  [bold green]✔[/bold green]  Secret Watcher Guard — "
        f"no secrets found in {file_count} staged file{'s' if file_count != 1 else ''}."
    )


def render_ai_offer(console: Console) -> bool:
    """Ask the user if they want a deeper AI scan. Returns True if yes."""
    console.print(
        "  [dim]Run deeper AI scan for edge cases?[/dim] [bold][y/N][/bold]: ",
        end="",
    )
    try:
        answer = input().strip().lower()
    except (EOFError, KeyboardInterrupt):
        return False
    return answer == "y"


def render_ai_key_hint(console: Console) -> None:
    console.print(
        "  [dim]↳  Tip: run[/dim] [bold]secretwatch guard set-key[/bold] "
        "[dim]to enable a deeper AI scan for edge cases.[/dim]"
    )
