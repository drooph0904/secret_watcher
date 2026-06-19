"""Command-line interface for Open Source Secret Watcher.

Commands
--------
secretwatch discover            Discover public repositories (dry-run unless --queue)
secretwatch scan                Scan queued repositories with TruffleHog
secretwatch report              Generate responsible-disclosure reports
secretwatch dashboard           Live Rich dashboard
secretwatch export findings.csv Export findings to CSV
secretwatch stats               Print aggregate statistics
"""

from __future__ import annotations

import asyncio
from typing import Optional

import typer
from rich.console import Console
from rich.table import Table

from ..discovery import discoverer
from ..export import export_findings
from ..guard.ai_scan import get_api_key, run_ai_scan, set_api_key
from ..guard.hook import install_hook, uninstall_hook
from ..guard.scanner import get_staged_lines, scan_staged
from ..guard.threat import Severity
from ..guard.ui import render_ai_key_hint, render_ai_offer, render_clean, render_findings
from ..notifications.reporter import generate_reports
from ..scanner.scan_manager import scan_queue
from .context import AppContext, build_context

app = typer.Typer(
    add_completion=False,
    rich_markup_mode="rich",
    help=(
        "[bold]Open Source Secret Watcher[/bold] — two tools in one.\n\n"
        "[bold cyan]── Pre-commit Guard ──────────────────────────────────────[/]\n"
        "Blocks leaked secrets before they reach git. Works in any repo, any language.\n\n"
        "  [green]secretwatch guard install[/]   → wire the hook into your current repo\n"
        "  [green]secretwatch guard scan[/]      → run manually (the hook calls this)\n"
        "  [green]secretwatch guard set-key[/]   → store OpenAI key for deeper AI scan\n\n"
        "[bold cyan]── Public Repo Scanner ───────────────────────────────────[/]\n"
        "Discovers public GitHub repos and scans them for exposed secrets (responsible disclosure).\n\n"
        "  [green]secretwatch discover[/]        → find repos matching your keywords\n"
        "  [green]secretwatch scan[/]            → scan queued repos with TruffleHog\n"
        "  [green]secretwatch report[/]          → generate disclosure reports\n"
        "  [green]secretwatch dashboard[/]       → live Rich dashboard\n"
        "  [green]secretwatch stats[/]           → aggregate statistics"
    ),
)
console = Console()

# Shared options, resolved per-command.
_CONFIG_OPT = typer.Option(None, "--config", "-c", help="Path to config.toml")
_MOCK_OPT = typer.Option(
    False, "--mock", help="Use offline mocks (no network / TruffleHog needed)."
)


def _ctx(config: Optional[str], mock: bool) -> AppContext:
    return build_context(config, mock=mock)


def _run_discovery(ctx: AppContext, *, queue: bool) -> int:
    """Run (incremental) discovery and optionally queue the results.

    Returns the number of NEW repositories queued. Shared by the ``discover`` command
    and ``scan --discover`` so both behave identically.
    """
    from datetime import datetime, timezone

    from ..database import repository as repo_db

    # Incremental mode: search for repos pushed since the last discovery run.
    since = None
    if ctx.settings.discovery.incremental:
        with ctx.session_factory() as session:
            since = repo_db.get_last_discovery(session)
        if since:
            console.print(
                f"[dim]Incremental discovery: repos pushed since "
                f"{since:%Y-%m-%d %H:%M UTC} (any creation date).[/]"
            )
        else:
            console.print(
                "[dim]Incremental discovery: first run — using the creation window.[/]"
            )

    repos = asyncio.run(
        discoverer.discover(ctx.repo_source(), ctx.settings.discovery, since=since)
    )

    table = Table(title="Discovered public repositories")
    table.add_column("Repository")
    table.add_column("Stars", justify="right")
    table.add_column("Language")
    for r in repos:
        table.add_row(r.full_name or r.url, str(r.stars), r.language or "-")
    console.print(table)

    if not queue:
        console.print("[dim]Dry-run: nothing queued. Re-run with --queue to enqueue.[/]")
        return 0

    with ctx.session_factory() as session:
        added = discoverer.queue_repositories(session, repos)
        if ctx.settings.discovery.incremental:
            repo_db.set_last_discovery(session, datetime.now(timezone.utc))
    console.print(f"[green]Queued {added} new repositories for scanning.[/]")
    return added


@app.command(rich_help_panel="Public Repo Scanner")
def discover(
    config: Optional[str] = _CONFIG_OPT,
    mock: bool = _MOCK_OPT,
    queue: bool = typer.Option(
        False, "--queue", help="Add discovered repos to the scan queue (default: dry-run)."
    ),
    limit: Optional[int] = typer.Option(None, help="Override max results."),
) -> None:
    """Discover public repositories matching configured keywords."""
    ctx = _ctx(config, mock)
    if limit:
        ctx.settings.discovery.max_results = limit
    _run_discovery(ctx, queue=queue)


@app.command(rich_help_panel="Public Repo Scanner")
def scan(
    config: Optional[str] = _CONFIG_OPT,
    mock: bool = _MOCK_OPT,
    limit: int = typer.Option(50, help="Max queued repositories to scan per run."),
    all_: bool = typer.Option(
        False, "--all", help="Scan the entire pending queue, ignoring --limit."
    ),
    discover_first: bool = typer.Option(
        False,
        "--discover",
        help="Run incremental discovery first to pick up new repos, then scan.",
    ),
) -> None:
    """Scan queued repositories for secrets using TruffleHog.

    Already-scanned repos are skipped automatically; each run continues from where the
    last left off (the queue is processed in discovery order). With --discover, newly
    created repos are detected and scanned alongside the older pending ones.
    """
    from ..database import repository as repo_db

    ctx = _ctx(config, mock)
    scanner = ctx.scanner()

    if not mock and not scanner.is_available():  # type: ignore[attr-defined]
        console.print(
            "[red]TruffleHog not found.[/] Install it (https://github.com/trufflesecurity/trufflehog) "
            "or run with --mock for an offline demo."
        )
        raise typer.Exit(code=1)

    # Optionally fold in newly created repositories before scanning.
    if discover_first:
        _run_discovery(ctx, queue=True)

    effective_limit = 1_000_000 if all_ else limit
    with ctx.session_factory() as session:
        last = repo_db.get_last_scanned(session)
        if last:
            console.print(f"[dim]Resuming after last scanned: {last}[/]")
        summary = asyncio.run(
            scan_queue(session, scanner, ctx.settings, limit=effective_limit)
        )

    console.print(
        f"[green]Scanned[/] {summary.scanned}  "
        f"[red]failed[/] {summary.failed}  "
        f"[yellow]findings[/] {summary.findings}  "
        f"[dim]dropped(low-confidence) {summary.skipped_low_confidence}[/]"
    )


@app.command(rich_help_panel="Public Repo Scanner")
def report(
    config: Optional[str] = _CONFIG_OPT,
    mock: bool = _MOCK_OPT,
    limit: Optional[int] = typer.Option(None, help="Max pending findings to report."),
) -> None:
    """Generate responsible-disclosure reports (email + Markdown) for findings."""
    ctx = _ctx(config, mock)
    with ctx.session_factory() as session:
        written = generate_reports(session, ctx.settings, limit=limit)
    if written:
        console.print(f"[green]Wrote {len(written)} report files to "
                      f"{ctx.settings.reports.output_dir}/[/]")
    else:
        console.print("[dim]No pending findings to report.[/]")


@app.command(rich_help_panel="Public Repo Scanner")
def dashboard(
    config: Optional[str] = _CONFIG_OPT,
    mock: bool = _MOCK_OPT,
    once: bool = typer.Option(False, "--once", help="Render once and exit."),
) -> None:
    """Show the live Rich dashboard."""
    from ..dashboard import dashboard as dash

    ctx = _ctx(config, mock)
    if once:
        with ctx.session_factory() as session:
            console.print(dash.render(session))
    else:
        dash.run_live(ctx.session_factory, console=console)


@app.command(rich_help_panel="Public Repo Scanner")
def export(
    target: str = typer.Argument("findings.csv", help="Output CSV path."),
    config: Optional[str] = _CONFIG_OPT,
    mock: bool = _MOCK_OPT,
    include_raw: bool = typer.Option(
        False,
        "--include-raw",
        help="Include the raw secret column (only populated if store_raw_secrets was on).",
    ),
) -> None:
    """Export findings to a CSV file (masked previews only by default)."""
    ctx = _ctx(config, mock)
    if include_raw:
        console.print(
            "[red]Warning:[/] exporting raw secrets to a plaintext CSV — handle with care."
        )
    with ctx.session_factory() as session:
        rows = export_findings(session, target, include_raw=include_raw)
    console.print(f"[green]Exported {rows} findings to {target}[/]")


@app.command(rich_help_panel="Public Repo Scanner")
def stats(
    config: Optional[str] = _CONFIG_OPT,
    mock: bool = _MOCK_OPT,
) -> None:
    """Print aggregate statistics."""
    from ..database import repository as repo_db

    ctx = _ctx(config, mock)
    with ctx.session_factory() as session:
        data = repo_db.stats(session)
        last_scanned = repo_db.get_last_scanned(session)

    table = Table(title="Secret Watcher Statistics")
    table.add_column("Metric")
    table.add_column("Value", justify="right")
    table.add_row("Repositories", str(data["total_repositories"]))
    table.add_row("Scanned", str(data["scanned"]))
    table.add_row("Queued", str(data["queued"]))
    table.add_row("Total findings", str(data["total_findings"]))
    if last_scanned:
        table.add_row("Last scanned", last_scanned)
    for sev, count in data["by_severity"].items():
        table.add_row(f"  severity: {sev}", str(count))
    for cat, count in data["by_category"].items():
        table.add_row(f"  type: {cat}", str(count))
    console.print(table)


# ---------------------------------------------------------------------------
# Guard sub-app
# ---------------------------------------------------------------------------
guard_app = typer.Typer(
    name="guard",
    help="Pre-commit secret scanner — install a git hook and scan staged files.",
)
app.add_typer(guard_app)


@guard_app.command("install")
def guard_install() -> None:
    """Install the pre-commit hook in the current git repository."""
    try:
        path = install_hook()
        console.print(f"[green]Hook installed at {path}[/green]")
        console.print("  Every [bold]git commit[/bold] will now scan staged files for secrets.")
    except RuntimeError as exc:
        console.print(f"[red]{exc}[/red]")
        raise typer.Exit(code=1)


@guard_app.command("uninstall")
def guard_uninstall() -> None:
    """Remove the pre-commit hook installed by Secret Watcher Guard."""
    try:
        removed = uninstall_hook()
    except RuntimeError as exc:
        console.print(f"[red]{exc}[/red]")
        raise typer.Exit(code=1)
    if removed:
        console.print("[green]Hook removed.[/green]")
    else:
        console.print("[dim]No Secret Watcher Guard hook found (nothing removed).[/dim]")


@guard_app.command("scan")
def guard_scan(
    min_severity: str = typer.Option(
        "HIGH",
        "--min-severity",
        help="Minimum severity to block commit: LOW, MEDIUM, HIGH, CRITICAL.",
    ),
) -> None:
    """Scan staged files for secrets. Called automatically by the pre-commit hook."""
    try:
        threshold = Severity(min_severity.upper())
    except ValueError:
        console.print(f"[red]Invalid severity '{min_severity}'. Use LOW/MEDIUM/HIGH/CRITICAL.[/red]")
        raise typer.Exit(code=1)

    _severity_order = [Severity.LOW, Severity.MEDIUM, Severity.HIGH, Severity.CRITICAL]

    staged = get_staged_lines()
    file_count = len(staged)

    findings = scan_staged()
    blocking = [
        f for f in findings
        if _severity_order.index(f.severity) >= _severity_order.index(threshold)
    ]

    if blocking:
        render_findings(blocking, console)
        raise typer.Exit(code=1)

    render_clean(file_count, console)

    # Offer AI scan only when clean
    if get_api_key():
        if render_ai_offer(console):
            ai_findings = run_ai_scan(staged, console)
            ai_blocking = [
                f for f in ai_findings
                if _severity_order.index(f.severity) >= _severity_order.index(threshold)
            ]
            if ai_blocking:
                render_findings(ai_blocking, console)
                raise typer.Exit(code=1)
            console.print("  [green]AI scan clean — commit proceeding.[/green]")
    else:
        render_ai_key_hint(console)


@guard_app.command("set-key")
def guard_set_key(
    key: str = typer.Argument(..., help="Your OpenAI API key (sk-proj-...)"),
) -> None:
    """Store an OpenAI API key for the optional AI deeper scan."""
    set_api_key(key)
    console.print("[green]API key stored in system keychain.[/green]")
    console.print("  The deeper AI scan will now be offered after clean local scans.")


if __name__ == "__main__":
    app()
