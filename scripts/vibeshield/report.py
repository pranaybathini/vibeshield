"""Markdown and JSON reports."""

from __future__ import annotations

import json
from datetime import datetime, timezone

from vibeshield import __version__
from vibeshield.audit import AuditResult
from vibeshield.model import Finding

NOT_COVERED = [
    "Business-logic flaws that need knowledge of intended behaviour.",
    "Runtime behaviour: nothing was executed, deployed or tested against a live database.",
    "Database state that differs from the migrations (changes made in the Supabase dashboard).",
    "Authentication providers, email templates, rate limiting, CORS and HTTP security headers.",
    "Third-party services other than Supabase, and infrastructure configuration.",
    "Code shapes the lightweight parser does not follow (see docs/limitations.md).",
]


def _finding_md(f: Finding) -> str:
    locs = ", ".join(f"`{loc}`" + (f" ({loc.note})" if loc.note else "") for loc in f.locations)
    lines = [
        f"### {f.id} · {f.title}",
        "",
        "| Rule | Severity | Confidence | Classification | Source |",
        "|---|---|---|---|---|",
        f"| {f.rule_id} | {f.severity} | {f.confidence} | {f.classification} | "
        f"{f.source}{' (also: ' + ', '.join(f.also_reported_by) + ')' if f.also_reported_by else ''} |",
        "",
        f"**Location:** {locs}",
        "",
        "**Evidence**",
        "",
        *[f"- {e}" for e in f.evidence],
        "",
        f"**Root cause:** {f.root_cause}",
        "",
        f"**Attack scenario:** {f.attack_scenario}",
        "",
        "**Preconditions:** " + (" ".join(f.preconditions) if f.preconditions else "None identified."),
        "",
        f"**Impact:** {f.impact}",
        "",
        f"**Remediation:** {f.remediation}",
        "",
        f"**Verification test:** {f.verification}",
    ]
    if f.references:
        lines += ["", "**References:** " + ", ".join(f.references)]
    return "\n".join(lines)


def to_markdown(result: AuditResult) -> str:
    vulns = [f for f in result.findings if f.kind == "vulnerability"]
    confirmed = [f for f in vulns if f.classification == "Confirmed"]
    potential = [f for f in vulns if f.classification != "Confirmed"]
    improvements = [f for f in result.findings if f.kind == "improvement"]
    cov = result.coverage
    counts: dict[str, int] = {}
    for f in vulns:
        counts[f.severity] = counts.get(f.severity, 0) + 1
    out = [
        "# VibeShield security triage report",
        "",
        f"Generated {datetime.now(timezone.utc).strftime('%Y-%m-%d %H:%M UTC')} by VibeShield {__version__}.",
        "",
        "> This is the automated triage stage. Findings are candidates until an agent or person "
        "has traced and validated them. **No findings does not mean the application is secure.**",
        "",
        "## Summary",
        "",
        f"- Stack detected: {', '.join(result.inventory.frameworks) or 'unknown'}",
        f"- Scanned {cov.files_scanned} source files, {cov.sql_files} SQL files, "
        f"{cov.tables} tables and {cov.entry_points} server entry points.",
        "- Candidate vulnerabilities: "
        + (
            ", ".join(f"{counts[s]} {s}" for s in ("critical", "high", "medium", "low", "info") if s in counts)
            or "none"
        )
        + f" ({len(confirmed)} confirmed, {len(potential)} potential).",
        f"- External scanners run: {', '.join(cov.scanners_run) or 'none'}.",
        "",
    ]
    sections = [
        ("Verified vulnerabilities", confirmed, "None at this stage."),
        ("Potential vulnerabilities", potential, "None found by the automated checks."),
        ("Security improvements", improvements, "None suggested."),
    ]
    for heading, items, empty in sections:
        out += [f"## {heading}", ""]
        if not items:
            out += [empty, ""]
        for f in items:
            out += [_finding_md(f), ""]
    out += ["## Checks that were not possible", ""]
    out += [f"- {n}" for n in cov.not_possible + cov.notes] or ["- None."]
    out += ["", "## Areas not covered by this audit", ""]
    out += [f"- {n}" for n in NOT_COVERED]
    out.append("")
    return "\n".join(out)


def to_json(result: AuditResult) -> str:
    payload = {
        "tool": "vibeshield",
        "version": __version__,
        "root": str(result.root),
        "findings": [f.to_dict() for f in result.findings],
        "coverage": {
            "files_scanned": result.coverage.files_scanned,
            "sql_files": result.coverage.sql_files,
            "tables": result.coverage.tables,
            "entry_points": result.coverage.entry_points,
            "scanners_run": result.coverage.scanners_run,
            "not_possible": result.coverage.not_possible,
            "notes": result.coverage.notes,
        },
    }
    return json.dumps(payload, indent=2)
