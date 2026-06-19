from __future__ import annotations

from dataclasses import dataclass
from enum import Enum
from typing import Protocol, runtime_checkable


class Severity(str, Enum):
    CRITICAL = "CRITICAL"
    HIGH = "HIGH"
    MEDIUM = "MEDIUM"
    LOW = "LOW"

    @property
    def color(self) -> str:
        return {
            "CRITICAL": "bold red",
            "HIGH": "red",
            "MEDIUM": "yellow",
            "LOW": "dim",
        }[self.value]


@dataclass(slots=True)
class Finding:
    file_path: str
    line_number: int
    category: str
    severity: Severity
    masked_preview: str
    detector_name: str


@dataclass(slots=True)
class Remediation:
    rotate_url: str
    gitignore_rule: str
    safe_alternative: str
    description: str


@runtime_checkable
class Threat(Protocol):
    name: str

    def scan(
        self, file_path: str, added_lines: list[tuple[int, str]]
    ) -> list[Finding]: ...

    def remediate(self, finding: Finding) -> Remediation: ...
