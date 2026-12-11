"""Data model shared by the analysers, scanner adapters and reporters."""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
from typing import Any

SEVERITIES = ("critical", "high", "medium", "low", "info")
VERDICTS = ("confirmed", "needs_validation", "rejected")
CLASSIFICATIONS = ("Confirmed", "Likely", "Unverified")
KINDS = ("vulnerability", "improvement")


@dataclass(frozen=True)
class Location:
    file: str
    line: int
    note: str = ""

    def __str__(self) -> str:
        return f"{self.file}:{self.line}"


@dataclass
class Finding:
    """One candidate issue. Every field maps to a section of the report."""

    rule_id: str
    title: str
    category: str
    severity: str
    confidence: str
    classification: str
    locations: list[Location]
    evidence: list[str]
    root_cause: str
    attack_scenario: str
    preconditions: list[str]
    impact: str
    remediation: str
    verification: str
    references: list[str] = field(default_factory=list)
    source: str = "vibeshield"
    kind: str = "vulnerability"
    also_reported_by: list[str] = field(default_factory=list)
    id: str = ""
    # Stable across line shifts: rule, file and the text of the primary line.
    fingerprint: str = ""
    # "new" or "unchanged" when the audit ran against a baseline.
    baseline_state: str = ""
    # Second-opinion verdict: "confirmed", "needs_validation" or "rejected".
    verdict: str = ""
    verdict_reason: str = ""
    # A ready-to-apply SQL migration that closes the finding, when one can be generated.
    fix: str = ""

    def __post_init__(self) -> None:
        if self.severity not in SEVERITIES:
            raise ValueError(f"unknown severity {self.severity!r}")
        if self.classification not in CLASSIFICATIONS:
            raise ValueError(f"unknown classification {self.classification!r}")
        if self.kind not in KINDS:
            raise ValueError(f"unknown kind {self.kind!r}")
        if not self.locations:
            raise ValueError("a finding needs at least one location")

    @property
    def primary(self) -> Location:
        return self.locations[0]

    def files(self) -> set[str]:
        return {loc.file for loc in self.locations}

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class Coverage:
    """What the audit could and could not look at."""

    files_scanned: int = 0
    sql_files: int = 0
    entry_points: int = 0
    tables: int = 0
    not_possible: list[str] = field(default_factory=list)
    scanners_run: list[str] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)


SEVERITY_ORDER = {name: index for index, name in enumerate(SEVERITIES)}


def sort_key(finding: Finding) -> tuple[int, str, int, str]:
    return (
        SEVERITY_ORDER[finding.severity],
        finding.primary.file,
        finding.primary.line,
        finding.rule_id,
    )


def assign_ids(findings: list[Finding]) -> list[Finding]:
    ordered = sorted(findings, key=sort_key)
    for index, finding in enumerate(ordered, start=1):
        finding.id = f"VS-{index:04d}"
    return ordered
