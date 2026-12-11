"""Command-line interface."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from vibeshield import __version__
from vibeshield.audit import AuditResult, inventory_dict, run_audit
from vibeshield.catalog import RULES
from vibeshield.model import SEVERITY_ORDER
from vibeshield.report import to_json, to_markdown, to_sarif
from vibeshield.review import apply_baseline, apply_verdicts, baseline_document, load_baseline, load_verdicts
from vibeshield.scanners import SCANNERS

FORMATS = {
    "markdown": ["markdown"],
    "json": ["json"],
    "sarif": ["sarif"],
    "both": ["markdown", "json"],
    "all": ["markdown", "json", "sarif"],
}
FILE_NAMES = {"markdown": "vibeshield-report.md", "json": "vibeshield-report.json", "sarif": "vibeshield.sarif"}


def _scanner_list(value: str) -> list[str]:
    if value == "none":
        return []
    if value == "auto":
        return [name for name, s in SCANNERS.items() if s.available()]
    names = [v.strip() for v in value.split(",") if v.strip()]
    unknown = [n for n in names if n not in SCANNERS]
    if unknown:
        raise argparse.ArgumentTypeError(f"unknown scanner(s): {', '.join(unknown)}")
    return names


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="vibeshield",
        description="Security triage for Next.js + Supabase applications. Reads files only; never executes project code.",
    )
    parser.add_argument("--version", action="version", version=f"vibeshield {__version__}")
    sub = parser.add_subparsers(dest="command", required=True)

    audit = sub.add_parser("audit", help="run the checks and write a report")
    audit.add_argument("path", type=Path)
    audit.add_argument(
        "--format",
        choices=list(FORMATS),
        default="markdown",
        help="'both' is markdown and json; 'all' adds SARIF for GitHub code scanning",
    )
    audit.add_argument("--output", type=Path, help="directory for report files (default: print to stdout)")
    audit.add_argument(
        "--scanners",
        type=_scanner_list,
        default=[],
        help="'auto' (installed ones), 'none' (default), or a comma list: " + ",".join(SCANNERS),
    )
    audit.add_argument(
        "--fail-on",
        choices=["critical", "high", "medium", "low", "none", "never"],
        default="never",
        help="exit with status 2 if a vulnerability at or above this severity is found "
        "(only new ones when --baseline is given; rejected ones never count)",
    )
    audit.add_argument(
        "--baseline",
        type=Path,
        help="baseline file from `vibeshield baseline`, or an earlier JSON report; "
        "findings already in it are marked unchanged",
    )
    audit.add_argument(
        "--verdicts",
        type=Path,
        help="second-opinion verdicts (see references/verification.md). A verdict can "
        "reject a finding, so review changes to this file like code",
    )

    base = sub.add_parser("baseline", help="record the current findings so CI only fails on new ones")
    base.add_argument("path", type=Path)
    base.add_argument("-o", "--output", type=Path, required=True, help="file to write")

    fix = sub.add_parser("fix", help="write a SQL migration that closes the database findings, checked by a re-scan")
    fix.add_argument("path", type=Path)
    fix.add_argument("--output", type=Path, help="file for the migration (default: print to stdout)")

    inv = sub.add_parser("inventory", help="print a JSON map of routes, clients, tables and policies")
    inv.add_argument("path", type=Path)

    sub.add_parser("rules", help="list the built-in checks")
    sub.add_parser("scanners", help="show which optional scanners are installed")
    return parser


def _error(message: str) -> int:
    print(f"vibeshield: {message}", file=sys.stderr)
    return 1


def _review(result: AuditResult, baseline: Path | None, verdicts: Path | None) -> None:
    """Apply a baseline and verdicts. Raises ValueError on a bad file."""
    if verdicts is not None:
        loaded = load_verdicts(verdicts)
        kept, rejected, notes = apply_verdicts(result.root, result.findings, loaded)
        result.findings[:] = kept
        result.rejected += rejected
        result.coverage.notes += notes
    if baseline is not None:
        known = load_baseline(baseline)
        apply_baseline(result.findings, known)
        apply_baseline(result.rejected, known)


def _blocking(result: AuditResult, fail_on: str, baseline_used: bool) -> bool:
    if fail_on in {"none", "never"}:
        return False
    limit = SEVERITY_ORDER[fail_on]
    return any(
        f.kind == "vulnerability"
        and SEVERITY_ORDER[f.severity] <= limit
        and (not baseline_used or f.baseline_state == "new")
        for f in result.findings
    )


def _fix(args: argparse.Namespace) -> int:
    from vibeshield import fixes

    result = run_audit(args.path, scanners=[])
    fixes.attach_fixes(result)
    migration = fixes.combined_migration(result)
    vulns = [f for f in result.findings if f.kind == "vulnerability"]
    if not migration:
        print(f"No ready-made fix for the {len(vulns)} finding(s): they need code changes, see the audit report.")
        return 0
    check = fixes.verify_fixes(result, migration)
    fixed = sum(1 for f in vulns if f.fix)
    summary = (
        f"Fixes {fixed} of {len(vulns)} findings; re-scan: {len(check.resolved)} resolved, "
        f"{len(check.introduced)} introduced."
    )
    if args.output:
        args.output.parent.mkdir(parents=True, exist_ok=True)
        args.output.write_text(migration, encoding="utf-8")
        print(f"wrote {args.output}")
        print(summary)
    else:
        print(migration)
        print(summary, file=sys.stderr)
    for f in check.introduced:
        print(f"  introduced: {f.rule_id} at {f.primary}: {f.title}", file=sys.stderr)
    return 1 if check.introduced else 0


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    if args.command == "rules":
        for rule in RULES.values():
            print(f"{rule.id:15} {rule.severity:9} {rule.title}")
        return 0
    if args.command == "scanners":
        for name, scanner in SCANNERS.items():
            state = "installed" if scanner.available() else f"missing: {scanner.install_hint}"
            print(f"{name:12} {state}")
        return 0
    if not args.path.is_dir():
        return _error(f"{args.path} is not a directory")
    if args.command == "inventory":
        result = run_audit(args.path, scanners=[])
        print(json.dumps(inventory_dict(result), indent=2))
        return 0
    if args.command == "baseline":
        result = run_audit(args.path, scanners=[])
        args.output.parent.mkdir(parents=True, exist_ok=True)
        args.output.write_text(baseline_document(result.findings), encoding="utf-8")
        count = sum(1 for f in result.findings if f.kind == "vulnerability")
        print(f"wrote {args.output} ({count} finding(s))")
        return 0
    if args.command == "fix":
        return _fix(args)

    result = run_audit(args.path, scanners=args.scanners)
    try:
        _review(result, args.baseline, args.verdicts)
    except ValueError as exc:
        return _error(str(exc))

    renderers = {
        "markdown": lambda: to_markdown(result),
        "json": lambda: to_json(result),
        "sarif": lambda: to_sarif(result, base=Path.cwd()),
    }
    outputs = [(FILE_NAMES[kind], renderers[kind]()) for kind in FORMATS[args.format]]
    if args.output:
        args.output.mkdir(parents=True, exist_ok=True)
        for name, content in outputs:
            (args.output / name).write_text(content, encoding="utf-8")
            print(f"wrote {args.output / name}")
    else:
        print("\n\n".join(content for _, content in outputs))

    return 2 if _blocking(result, args.fail_on, args.baseline is not None) else 0
