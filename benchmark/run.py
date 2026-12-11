#!/usr/bin/env python3
"""Run VibeShield on every benchmark app, score it and write benchmark/RESULTS.md.

Usage:
    python benchmark/run.py                 # run, score, write benchmark/RESULTS.md
    python benchmark/run.py --check         # fail if the numbers differ from the committed RESULTS.md
    python benchmark/run.py --keep DIR      # also keep the SARIF files in DIR

Other tools are scored with score.py directly: put their SARIF in a folder as
<app>.sarif and run `python benchmark/score.py --dir FOLDER`.
"""

from __future__ import annotations

import argparse
import json
import re
import shutil
import subprocess
import sys
import tempfile
from collections.abc import Mapping
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent
sys.path.insert(0, str(HERE))

import score  # noqa: E402

CLI = ROOT / "scripts" / "vibeshield.py"
RESULTS_MD = HERE / "RESULTS.md"
NUMBERS_TAG = "benchmark-numbers"


class RunError(Exception):
    """VibeShield could not be run or produced no SARIF."""


def vibeshield_version(python: str = sys.executable, cli: Path = CLI) -> str:
    proc = subprocess.run([python, str(cli), "--version"], capture_output=True, text=True, cwd=ROOT, check=False)
    text = (proc.stdout or proc.stderr).strip()
    return text.split()[-1] if proc.returncode == 0 and text else "unknown"


def run_vibeshield(app_dir: Path, out_base: Path, python: str = sys.executable, cli: Path = CLI) -> Path:
    """Audit one app with SARIF output and return the path of the SARIF file."""
    cmd = [python, str(cli), "audit", str(app_dir), "--format", "sarif", "--output", str(out_base)]
    proc = subprocess.run(cmd, capture_output=True, text=True, cwd=ROOT, check=False)
    if proc.returncode not in (0, 2) or "invalid choice" in proc.stderr:
        detail = (proc.stderr or proc.stdout).strip().splitlines()
        hint = ""
        if "invalid choice" in proc.stderr and "sarif" in proc.stderr:
            hint = " This VibeShield version has no SARIF output (--format sarif); the benchmark needs it."
        raise RunError(
            f"VibeShield failed on {app_dir.name} (exit {proc.returncode}).{hint}"
            + (f"\n  {detail[-1]}" if detail else "")
        )
    sarif = find_sarif(out_base)
    if sarif is None:
        raise RunError(
            f"VibeShield ran on {app_dir.name} but wrote no SARIF file at {out_base}.sarif or in {out_base}/. "
            "Check that this version supports --format sarif."
        )
    return sarif


def find_sarif(out_base: Path) -> Path | None:
    """Accept both conventions: --output as a file base (<base>.sarif) or as a directory."""
    candidate = out_base.with_name(out_base.name + ".sarif")
    if candidate.is_file():
        return candidate
    if out_base.is_file() and out_base.suffix == ".sarif":
        return out_base
    if out_base.is_dir():
        found = sorted(out_base.glob("*.sarif"))
        if len(found) == 1:
            return found[0]
    return None


def run_all(truth: Mapping[str, Any], workdir: Path, keep: Path | None = None) -> list[score.AppScore]:
    scores = []
    for app in sorted(truth["apps"]):
        app_dir = score.APPS_ROOT / app
        sarif = run_vibeshield(app_dir, workdir / app)
        if keep is not None:
            keep.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(sarif, keep / f"{app}.sarif")
        results = score.load_results(sarif, app, app_dir)
        scores.append(score.score_app(app, truth["apps"][app], results))
    return scores


# --------------------------------------------------------------------------- RESULTS.md


def numbers(data: Mapping[str, Any]) -> dict[str, Any]:
    """The part of a score report that --check compares."""
    out: dict[str, Any] = {}
    for app, s in data["apps"].items():
        out[app] = {
            "tp": s["tp"],
            "fn": s["fn"],
            "fp": s["fp"],
            "missed": [m["id"] for m in s["missed"]],
            "false_positives": [f"{f['file']}:{f['line']}" for f in s["false_positives"]],
        }
    o = data["overall"]
    out["overall"] = {"tp": o["tp"], "fn": o["fn"], "fp": o["fp"]}
    return out


def _row(name: str, s: Mapping[str, Any]) -> str:
    return f"| {name} | {s['tp']} | {s['fn']} | {s['fp']} | {score.pct(s['recall'])} | {score.pct(s['precision'])} |"


def to_markdown(data: Mapping[str, Any], truth: Mapping[str, Any], version: str, date: str) -> str:
    lines = [
        "# VibeShield benchmark results",
        "",
        f"Date: {date}. VibeShield {version}, built-in checks only, SARIF output scored with "
        "`benchmark/score.py` against `benchmark/truth.json` (version "
        f"{truth['version']}). Regenerate with `python benchmark/run.py`.",
        "",
        "| App | True positives | Missed | False positives | Recall | Precision |",
        "|---|---|---|---|---|---|",
    ]
    for app, s in data["apps"].items():
        lines.append(_row(app, s))
    lines.append(_row("**Overall**", data["overall"]))
    lines += ["", "## Recall by category", "", "| Category | Found | Planted | Recall |", "|---|---|---|---|"]
    for name, c in data["overall"]["categories"].items():
        lines.append(f"| {name} | {c['found']} | {c['total']} | {score.pct(c['recall'])} |")

    lines += ["", "## Missed vulnerabilities", ""]
    missed = [(app, m) for app, s in data["apps"].items() for m in s["missed"]]
    lines += [f"- {m['id']} ({app}, {m['category']}): {m['summary']}" for app, m in missed] or ["None."]

    lines += ["", "## False positives", ""]
    fps = [(app, f) for app, s in data["apps"].items() for f in s["false_positives"]]
    for app, f in fps:
        where = f"{f['file']}:{f['line']}" if f["file"] else "(no location)"
        label = f"inside safe pattern {f['safe_id']}" if f["safe_id"] else "outside every labelled range"
        rule = f" {f['rule']}" if f["rule"] else ""
        lines.append(f"- {app}/{where}{rule}: {label}")
    if not fps:
        lines.append("None.")

    lines += [
        "",
        "## Read this before quoting the numbers",
        "",
        "The benchmark apps, their ground truth and VibeShield were all written by the same author. "
        "The apps are small and the planted bugs are the kinds VibeShield was designed to look for, so "
        "these numbers show how the tool behaves on code it was built for, not how it would do on "
        "real applications. No other tools have been run on this benchmark. Any tool that writes SARIF "
        "can be scored the same way: put its output in a folder as `<app>.sarif` for each app and run "
        "`python benchmark/score.py --dir FOLDER`. See `benchmark/README.md`.",
        "",
        f"<!-- {NUMBERS_TAG}: {json.dumps(numbers(data), sort_keys=True)} -->",
        "",
    ]
    return "\n".join(lines)


def committed_numbers(path: Path) -> dict[str, Any] | None:
    if not path.is_file():
        return None
    match = re.search(rf"<!-- {NUMBERS_TAG}: (.*?) -->", path.read_text(encoding="utf-8"))
    if not match:
        return None
    try:
        value = json.loads(match.group(1))
    except json.JSONDecodeError:
        return None
    return value if isinstance(value, dict) else None


def compare(old: Mapping[str, Any], new: Mapping[str, Any]) -> list[str]:
    diffs = []
    for key in sorted(set(old) | set(new)):
        if key not in old:
            diffs.append(f"{key}: new in this run")
        elif key not in new:
            diffs.append(f"{key}: missing from this run")
        else:
            for field in sorted(set(old[key]) | set(new[key])):
                a, b = old[key].get(field), new[key].get(field)
                if a != b:
                    diffs.append(f"{key} {field}: committed {a}, now {b}")
    return diffs


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Run VibeShield on the benchmark apps and write RESULTS.md.")
    parser.add_argument("--check", action="store_true", help="compare with the committed RESULTS.md; write nothing")
    parser.add_argument("--keep", type=Path, help="copy each app's SARIF to DIR/<app>.sarif")
    parser.add_argument("--output", type=Path, default=RESULTS_MD, help="where to write RESULTS.md")
    args = parser.parse_args(argv)

    try:
        truth = score.load_truth()
        with tempfile.TemporaryDirectory(prefix="vibeshield-bench-") as tmp:
            scores = run_all(truth, Path(tmp), args.keep)
    except (RunError, score.ScoreError) as exc:
        print(f"run.py: {exc}", file=sys.stderr)
        return 2

    data = score.report(scores, truth, include_notes=False)
    print(score.format_text(data))
    if args.check:
        old = committed_numbers(args.output)
        if old is None:
            print(f"\nrun.py: {args.output} has no recorded numbers; run python benchmark/run.py first.")
            return 1
        diffs = compare(old, numbers(data))
        if diffs:
            print(f"\nBenchmark numbers differ from {args.output}:")
            print("\n".join(f"  {d}" for d in diffs))
            print("Run python benchmark/run.py and commit RESULTS.md if the change is intended.")
            return 1
        print(f"\nNumbers match {args.output}.")
        return 0

    date = datetime.now(timezone.utc).strftime("%Y-%m-%d")
    args.output.write_text(to_markdown(data, truth, vibeshield_version(), date), encoding="utf-8")
    print(f"\nwrote {args.output}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
