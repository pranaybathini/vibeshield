"""Command-line interface."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from vibeshield import __version__
from vibeshield.audit import inventory_dict, run_audit
from vibeshield.catalog import RULES
from vibeshield.model import SEVERITY_ORDER
from vibeshield.report import to_json, to_markdown
from vibeshield.scanners import SCANNERS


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
    audit.add_argument("--format", choices=["markdown", "json", "both"], default="markdown")
    audit.add_argument("--output", type=Path, help="directory for report files (default: print to stdout)")
    audit.add_argument(
        "--scanners",
        type=_scanner_list,
        default=[],
        help="'auto' (installed ones), 'none' (default), or a comma list: " + ",".join(SCANNERS),
    )
    audit.add_argument(
        "--fail-on",
        choices=["critical", "high", "medium", "low", "never"],
        default="never",
        help="exit with status 2 if a vulnerability at or above this severity is found",
    )

    inv = sub.add_parser("inventory", help="print a JSON map of routes, clients, tables and policies")
    inv.add_argument("path", type=Path)

    sub.add_parser("rules", help="list the built-in checks")
    sub.add_parser("scanners", help="show which optional scanners are installed")
    return parser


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
        print(f"vibeshield: {args.path} is not a directory", file=sys.stderr)
        return 1
    if args.command == "inventory":
        result = run_audit(args.path, scanners=[])
        print(json.dumps(inventory_dict(result), indent=2))
        return 0

    result = run_audit(args.path, scanners=args.scanners)
    outputs = []
    if args.format in {"markdown", "both"}:
        outputs.append(("vibeshield-report.md", to_markdown(result)))
    if args.format in {"json", "both"}:
        outputs.append(("vibeshield-report.json", to_json(result)))
    if args.output:
        args.output.mkdir(parents=True, exist_ok=True)
        for name, content in outputs:
            (args.output / name).write_text(content, encoding="utf-8")
            print(f"wrote {args.output / name}")
    else:
        print("\n\n".join(content for _, content in outputs))

    if args.fail_on != "never":
        limit = SEVERITY_ORDER[args.fail_on]
        if any(f.kind == "vulnerability" and SEVERITY_ORDER[f.severity] <= limit for f in result.findings):
            return 2
    return 0
