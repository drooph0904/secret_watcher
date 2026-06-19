"""CSV export of findings.

Exports the safe, derived fields only — the masked preview and fingerprint, never a
raw secret (which is never stored in the first place).
"""

from __future__ import annotations

import csv
from pathlib import Path

from sqlalchemy.orm import Session

from .database import repository as repo_db

_COLUMNS = [
    "repository_url",
    "owner",
    "full_name",
    "secret_category",
    "detector_name",
    "confidence",
    "risk_level",
    "risk_score",
    "entropy",
    "detection_source",
    "file_path",
    "line_number",
    "commit_hash",
    "secret_preview",
    "fingerprint",
    "detected_at",
    "notification_status",
]


def export_findings(
    session: Session, path: str | Path, *, include_raw: bool = False
) -> int:
    """Write all findings to ``path`` as CSV. Returns the number of rows written.

    By default only masked previews are exported. ``include_raw=True`` adds a ``secret``
    column with whatever raw value is stored (NULL unless store_raw_secrets was on when
    the finding was recorded) — an explicit opt-in so a routine export never leaks.
    """
    out = Path(path)
    if out.parent and str(out.parent) not in ("", "."):
        out.parent.mkdir(parents=True, exist_ok=True)

    columns = [*_COLUMNS, "secret"] if include_raw else _COLUMNS
    findings = repo_db.all_findings(session)
    with out.open("w", newline="", encoding="utf-8") as fh:
        writer = csv.DictWriter(fh, fieldnames=columns)
        writer.writeheader()
        for f in findings:
            repo = f.repository
            row = {
                    "repository_url": repo.url if repo else "",
                    "owner": repo.owner if repo else "",
                    "full_name": repo.full_name if repo else "",
                    "secret_category": f.secret_category,
                    "detector_name": f.detector_name,
                    "confidence": f.confidence,
                    "risk_level": f.risk_level,
                    "risk_score": f.risk_score,
                    "entropy": f.entropy,
                    "detection_source": f.detection_source,
                    "file_path": f.file_path,
                    "line_number": f.line_number if f.line_number is not None else "",
                    "commit_hash": f.commit_hash,
                    "secret_preview": f.secret_preview,
                    "fingerprint": f.fingerprint,
                    "detected_at": f.detected_at.isoformat(),
                    "notification_status": f.notification_status,
                }
            if include_raw:
                row["secret"] = f.secret or ""
            writer.writerow(row)
    return len(findings)
