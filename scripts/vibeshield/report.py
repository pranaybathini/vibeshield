"""Markdown, JSON and SARIF reports."""

from __future__ import annotations

import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from vibeshield import __version__
from vibeshield.audit import AuditResult
from vibeshield.catalog import RULES
from vibeshield.model import Finding, Location

NOT_COVERED = [
    "Business-logic flaws that need knowledge of intended behaviour.",
    "Runtime behaviour: nothing was executed, deployed or tested against a live database.",
    "Database state that differs from the migrations (changes made in the Supabase dashboard).",
    "Authentication providers, email templates, rate limits enforced outside the code (platform firewalls, gateways), CORS and HTTP security headers.",
    "Third-party services other than Supabase, and infrastructure configuration.",
    "Code shapes the lightweight parser does not follow (see docs/limitations.md).",
]


def _finding_md(f: Finding) -> str:
    locs = ", ".join(f"`{loc}`" + (f" ({loc.note})" if loc.note else "") for loc in f.locations)
    heading = f"### {f.id} · {f.title}"
    if f.baseline_state:
        heading += " · New" if f.baseline_state == "new" else " · Unchanged"
    lines = [
        heading,
        "",
        "| Rule | Severity | Confidence | Classification | Source |",
        "|---|---|---|---|---|",
        f"| {f.rule_id} | {f.severity} | {f.confidence} | {f.classification} | "
        f"{f.source}{' (also: ' + ', '.join(f.also_reported_by) + ')' if f.also_reported_by else ''} |",
        "",
        f"**Location:** {locs}",
        "",
        *([f"**Second opinion:** {f.verdict.replace('_', ' ')}. {f.verdict_reason}", ""] if f.verdict else []),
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
    if f.fix:
        lines += ["", "**Ready-made fix** (review before applying):", "", "```sql", f.fix.rstrip(), "```"]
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
    ]
    if any(f.baseline_state for f in vulns):
        new = sum(1 for f in vulns if f.baseline_state == "new")
        out.append(f"- Compared with the baseline: {new} new, {len(vulns) - new} unchanged.")
    if result.rejected:
        out.append(f"- Rejected by the second opinion: {len(result.rejected)}.")
    out.append("")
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
    if result.rejected:
        out += ["## Rejected by second opinion", ""]
        out += [f"- {f.rule_id} at `{f.primary}`: {f.title}. Reason: {f.verdict_reason}" for f in result.rejected]
        out.append("")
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
        "rejected": [f.to_dict() for f in result.rejected],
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


# -- SARIF ------------------------------------------------------------------------

SARIF_SCHEMA = "https://json.schemastore.org/sarif-2.1.0.json"
_SECURITY_SEVERITY = {"critical": "9.5", "high": "8.0", "medium": "5.5", "low": "3.0", "info": "1.0"}
_PRECISION = {"high": "high", "medium": "medium", "low": "low"}


def _level(f: Finding) -> str:
    if f.kind != "vulnerability":
        return "note"
    if f.severity in {"critical", "high"}:
        return "error"
    return "warning" if f.severity == "medium" else "note"


def _sarif_rule(f: Finding) -> dict[str, Any]:
    rule = RULES.get(f.rule_id)
    if rule is not None:
        title, category, severity = rule.title, rule.category, rule.severity
        root, remediation, verification = rule.root_cause, rule.remediation, rule.verification
        refs = list(rule.references)
    else:
        title, category, severity = f.title, f.category, f.severity
        root, remediation, verification = f.root_cause, f.remediation, f.verification
        refs = list(f.references)
    help_text = f"{remediation}\n\nHow to verify: {verification}"
    help_md = f"**Fix:** {remediation}\n\n**How to verify:** {verification}"
    if refs:
        help_md += "\n\n**References:** " + ", ".join(refs)
    entry: dict[str, Any] = {
        "id": f.rule_id,
        "name": "".join(part.capitalize() for part in f.rule_id.replace(":", "-").split("-")),
        "shortDescription": {"text": title},
        "fullDescription": {"text": root or title},
        "help": {"text": help_text, "markdown": help_md},
        "defaultConfiguration": {"level": _level(f) if rule is None else _level_for_severity(severity)},
        "properties": {
            "tags": ["security", category] + [f"external/cwe/{r.lower()}" for r in refs if r.startswith("CWE-")],
            "security-severity": _SECURITY_SEVERITY[severity],
            "precision": _PRECISION.get(f.confidence, "medium"),
        },
    }
    if rule is not None:
        entry["helpUri"] = (
            f"https://github.com/pranaybathini/vibeshield/blob/main/docs/supported-checks.md#{f.rule_id.lower()}"
        )
    return entry


def _level_for_severity(severity: str) -> str:
    if severity in {"critical", "high"}:
        return "error"
    return "warning" if severity == "medium" else "note"


def _sarif_location(loc: Location, prefix: str, index: int | None = None) -> dict[str, Any]:
    out: dict[str, Any] = {
        "physicalLocation": {
            "artifactLocation": {"uri": prefix + loc.file, "uriBaseId": "SRCROOT"},
            "region": {"startLine": max(1, int(loc.line))},
        }
    }
    if index is not None:
        out["id"] = index
    if loc.note:
        out["message"] = {"text": loc.note}
    return out


def _sarif_result(f: Finding, rule_index: dict[str, int], rejected: bool, prefix: str) -> dict[str, Any]:
    message = f.title + (f": {f.evidence[0]}" if f.evidence else "")
    res: dict[str, Any] = {
        "ruleId": f.rule_id,
        "ruleIndex": rule_index[f.rule_id],
        "level": _level(f),
        "message": {"text": message},
        "locations": [_sarif_location(f.primary, prefix)],
        "partialFingerprints": {"vibeshield/v1": f.fingerprint},
        "properties": {
            "id": f.id,
            "severity": f.severity,
            "confidence": f.confidence,
            "classification": f.classification,
            "kind": f.kind,
        },
    }
    if len(f.locations) > 1:
        res["relatedLocations"] = [_sarif_location(loc, prefix, i) for i, loc in enumerate(f.locations[1:], start=1)]
    if f.baseline_state:
        res["baselineState"] = f.baseline_state
    if f.verdict:
        res["properties"]["verdict"] = f.verdict
    if rejected:
        res["suppressions"] = [{"kind": "external", "justification": f.verdict_reason or "Rejected on review."}]
    return res


def to_sarif(result: AuditResult, base: Path | None = None) -> str:
    """SARIF 2.1.0 for GitHub code scanning and other SARIF consumers.

    File URIs are relative to ``base`` when the scanned root sits inside it
    (pass the repository checkout so code scanning can place the alerts), and
    relative to the scanned root otherwise.
    """
    srcroot = result.root
    prefix = ""
    if base is not None:
        base = base.resolve()
        if result.root == base or base in result.root.parents:
            srcroot = base
            rel = result.root.relative_to(base).as_posix()
            prefix = "" if rel == "." else rel + "/"
    everything = [(f, False) for f in result.findings] + [(f, True) for f in result.rejected]
    rules: list[dict[str, Any]] = []
    rule_index: dict[str, int] = {}
    for f, _ in sorted(everything, key=lambda item: item[0].rule_id):
        if f.rule_id not in rule_index:
            rule_index[f.rule_id] = len(rules)
            rules.append(_sarif_rule(f))
    run: dict[str, Any] = {
        "tool": {
            "driver": {
                "name": "VibeShield",
                "version": __version__,
                "semanticVersion": __version__,
                "informationUri": "https://github.com/pranaybathini/vibeshield",
                "rules": rules,
            }
        },
        "originalUriBaseIds": {"SRCROOT": {"uri": srcroot.as_uri() + "/"}},
        "results": [_sarif_result(f, rule_index, rejected, prefix) for f, rejected in everything],
        "columnKind": "unicodeCodePoints",
    }
    if result.coverage.not_possible or result.coverage.notes:
        run["invocations"] = [
            {
                "executionSuccessful": True,
                "toolExecutionNotifications": [
                    {"level": "warning", "message": {"text": text}}
                    for text in result.coverage.not_possible + result.coverage.notes
                ],
            }
        ]
    return json.dumps({"$schema": SARIF_SCHEMA, "version": "2.1.0", "runs": [run]}, indent=2) + "\n"
