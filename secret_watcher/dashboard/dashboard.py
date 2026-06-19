"""Rich terminal dashboard.

Renders an at-a-glance view of scanning activity: repositories scanned, queue depth,
findings by type and severity, confidence distribution, recent detections, and
notification status. ``render`` returns a renderable (used by tests and one-shot
display); ``run_live`` refreshes it on an interval.
"""

from __future__ import annotations

import time

from rich.columns import Columns
from rich.console import Console, Group, RenderableType
from rich.live import Live
from rich.panel import Panel
from rich.table import Table
from sqlalchemy.orm import Session

from ..database import repository as repo_db
from ..notifications.reporter import CATEGORY_LABELS

_SEVERITY_ORDER = ["critical", "high", "medium", "low"]
_SEVERITY_STYLE = {
    "critical": "bold red",
    "high": "red",
    "medium": "yellow",
    "low": "green",
}


def _overview_panel(data: dict) -> Panel:
    table = Table.grid(padding=(0, 2))
    table.add_column(justify="right", style="cyan")
    table.add_column(justify="left")
    table.add_row("Repositories", str(data["total_repositories"]))
    table.add_row("Scanned", str(data["scanned"]))
    table.add_row("Queue", str(data["queued"]))
    table.add_row("Findings", str(data["total_findings"]))
    return Panel(table, title="Overview", border_style="cyan")


def _severity_panel(data: dict) -> Panel:
    table = Table(expand=True)
    table.add_column("Severity")
    table.add_column("Count", justify="right")
    by_sev = data["by_severity"]
    for sev in _SEVERITY_ORDER:
        count = by_sev.get(sev, 0)
        table.add_row(
            f"[{_SEVERITY_STYLE[sev]}]{sev.upper()}[/]", str(count)
        )
    return Panel(table, title="By Severity", border_style="magenta")


def _category_panel(data: dict) -> Panel:
    table = Table(expand=True)
    table.add_column("Type")
    table.add_column("Count", justify="right")
    by_cat = sorted(data["by_category"].items(), key=lambda kv: kv[1], reverse=True)
    if not by_cat:
        table.add_row("[dim]none[/]", "0")
    for cat, count in by_cat:
        table.add_row(CATEGORY_LABELS.get(cat, cat), str(count))
    return Panel(table, title="By Type", border_style="blue")


def _notification_panel(data: dict) -> Panel:
    table = Table(expand=True)
    table.add_column("Status")
    table.add_column("Count", justify="right")
    by_n = data["by_notification"]
    for status in ("pending", "reported", "skipped"):
        table.add_row(status, str(by_n.get(status, 0)))
    return Panel(table, title="Notifications", border_style="green")


def _confidence_panel(findings) -> Panel:
    buckets = {"0.0-0.3": 0, "0.3-0.6": 0, "0.6-0.8": 0, "0.8-1.0": 0}
    for f in findings:
        c = f.confidence
        if c < 0.3:
            buckets["0.0-0.3"] += 1
        elif c < 0.6:
            buckets["0.3-0.6"] += 1
        elif c < 0.8:
            buckets["0.6-0.8"] += 1
        else:
            buckets["0.8-1.0"] += 1
    maximum = max(buckets.values()) or 1
    table = Table.grid(padding=(0, 1))
    table.add_column(justify="right")
    table.add_column()
    table.add_column(justify="right")
    for label, count in buckets.items():
        bar = "█" * int((count / maximum) * 20)
        table.add_row(label, f"[cyan]{bar}[/]", str(count))
    return Panel(table, title="Confidence Distribution", border_style="yellow")


def _recent_panel(findings) -> Panel:
    table = Table(expand=True)
    table.add_column("When", style="dim", no_wrap=True)
    table.add_column("Repo")
    table.add_column("Type")
    table.add_column("Sev", no_wrap=True)
    table.add_column("Preview", style="dim")
    if not findings:
        table.add_row("—", "[dim]no detections yet[/]", "", "", "")
    for f in findings:
        repo = f.repository
        sev = f.risk_level
        table.add_row(
            f.detected_at.strftime("%m-%d %H:%M"),
            (repo.full_name if repo else "")[:30],
            CATEGORY_LABELS.get(f.secret_category, f.secret_category),
            f"[{_SEVERITY_STYLE.get(sev, 'white')}]{sev.upper()}[/]",
            f.secret_preview,
        )
    return Panel(table, title="Recent Detections", border_style="red")


def render(session: Session) -> RenderableType:
    """Build the full dashboard renderable from the current database state."""
    data = repo_db.stats(session)
    recent = repo_db.recent_findings(session, limit=10)
    all_f = repo_db.all_findings(session)

    top_row = Columns(
        [
            _overview_panel(data),
            _severity_panel(data),
            _category_panel(data),
            _notification_panel(data),
        ],
        expand=True,
    )
    mid_row = _confidence_panel(all_f)
    bottom = _recent_panel(recent)

    header = Panel(
        "[bold]Open Source Secret Watcher[/] — defensive scanning dashboard\n"
        "[dim]Secrets are masked; raw values are never stored or used.[/]",
        border_style="white",
    )
    return Group(header, top_row, mid_row, bottom)


def run_live(
    session_factory, *, refresh_seconds: float = 3.0, console: Console | None = None
) -> None:
    """Continuously refresh the dashboard until interrupted (Ctrl-C)."""
    console = console or Console()
    with Live(console=console, refresh_per_second=4, screen=False) as live:
        try:
            while True:
                with session_factory() as session:
                    live.update(render(session))
                time.sleep(refresh_seconds)
        except KeyboardInterrupt:
            console.print("[dim]Dashboard stopped.[/]")
