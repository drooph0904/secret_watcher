"""Disclosure report generation.

For each finding, render an email template and a Markdown disclosure report and write
them to the reports directory. **No report is ever sent over the network** — files are
produced for a human to review and send manually. The finding's notification status is
advanced to ``reported`` once files are written.
"""

from __future__ import annotations

import logging
import re
from pathlib import Path

from jinja2 import Environment, FileSystemLoader, select_autoescape
from sqlalchemy.orm import Session

from ..config.settings import Settings
from ..database import repository as repo_db
from ..database.models import Finding
from .remediation import remediation_steps

logger = logging.getLogger(__name__)

_TEMPLATE_DIR = Path(__file__).parent / "templates"

CATEGORY_LABELS: dict[str, str] = {
    "openai": "OpenAI API key",
    "anthropic": "Anthropic API key",
    "aws": "AWS credential",
    "github": "GitHub token",
    "google": "Google API key",
    "stripe": "Stripe key",
    "slack": "Slack token",
    "azure": "Azure credential",
    "generic": "generic secret",
    "unknown": "unknown credential",
}


def _env() -> Environment:
    return Environment(
        loader=FileSystemLoader(str(_TEMPLATE_DIR)),
        autoescape=select_autoescape(enabled_extensions=()),
        trim_blocks=False,
        lstrip_blocks=False,
    )


def _slug(text: str) -> str:
    return re.sub(r"[^A-Za-z0-9._-]+", "_", text).strip("_") or "report"


def _context(finding: Finding) -> dict:
    repo = finding.repository
    return {
        "repo_url": repo.url if repo else "",
        "repo_full_name": (repo.full_name or repo.url) if repo else "",
        "repo_owner": repo.owner if repo else "",
        "file_path": finding.file_path,
        "line_number": finding.line_number,
        "commit_hash": finding.commit_hash,
        "detected_at": finding.detected_at.strftime("%Y-%m-%d %H:%M UTC"),
        "category": finding.secret_category,
        "category_label": CATEGORY_LABELS.get(
            finding.secret_category, finding.secret_category
        ),
        "confidence": f"{finding.confidence:.2f}",
        "risk_level": finding.risk_level,
        "risk_score": f"{finding.risk_score:.1f}",
        "detection_source": finding.detection_source,
        "secret_preview": finding.secret_preview,
        "remediation_steps": remediation_steps(finding.secret_category),
    }


def render_email(finding: Finding, settings: Settings) -> str:
    ctx = _context(finding)
    ctx["reporter_name"] = settings.reports.reporter_name
    ctx["reporter_contact"] = settings.reports.reporter_contact
    return _env().get_template("email.txt.j2").render(**ctx)


def render_markdown(finding: Finding, settings: Settings) -> str:
    ctx = _context(finding)
    ctx["reporter_name"] = settings.reports.reporter_name
    ctx["reporter_contact"] = settings.reports.reporter_contact
    return _env().get_template("disclosure.md.j2").render(**ctx)


def generate_reports(
    session: Session, settings: Settings, limit: int | None = None
) -> list[Path]:
    """Render email + Markdown for each pending finding; return written file paths."""
    out_dir = Path(settings.reports.output_dir)
    out_dir.mkdir(parents=True, exist_ok=True)

    written: list[Path] = []
    findings = repo_db.pending_findings(session, limit=limit)
    for finding in findings:
        repo = finding.repository
        base = f"{_slug(repo.full_name if repo else 'repo')}_{finding.id}"

        email_path = out_dir / f"{base}.email.txt"
        md_path = out_dir / f"{base}.disclosure.md"
        email_path.write_text(render_email(finding, settings), encoding="utf-8")
        md_path.write_text(render_markdown(finding, settings), encoding="utf-8")

        repo_db.set_notification_status(session, finding, "reported")
        written.extend([email_path, md_path])
        logger.info("Wrote disclosure report for finding %d", finding.id)

    return written
