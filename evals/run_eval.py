#!/usr/bin/env python3
"""Score VibeShield against the evaluation fixtures.

Each fixture in evals/fixtures has an expected-results file listing the
findings it should produce (rule ID + file). Vulnerable fixtures list at least
one; secure fixtures list none. A reported vulnerability matches an expected
entry when the rule ID is equal and one of its locations is in that file.

Usage:
    python3 evals/run_eval.py            # print and write evals/results/
    python3 evals/run_eval.py --check    # fail if results differ from the committed ones
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / "scripts"))

from vibeshield import __version__  # noqa: E402
from vibeshield.audit import run_audit  # noqa: E402
from vibeshield.catalog import RULES  # noqa: E402

FIXTURES = HERE / "fixtures"
EXPECTED = HERE / "expected-results"
RESULTS = HERE / "results"


def score(suite: str) -> dict[str, object]:
    rows = []
    totals = {"tp": 0, "fp": 0, "fn": 0}
    by_category: dict[str, dict[str, int]] = {}
    for expected_file in sorted(EXPECTED.glob("*.json")):
        spec = json.loads(expected_file.read_text())
        if spec.get("suite", "core") != suite:
            continue
        fixture = FIXTURES / spec["fixture"]
        result = run_audit(fixture, scanners=[])
        reported = [f for f in result.findings if f.kind == "vulnerability"]
        unmatched = list(reported)
        tp = fn = 0
        missed = []
        for item in spec["expected"]:
            category = RULES[item["rule_id"]].category
            stats = by_category.setdefault(category, {"expected": 0, "detected": 0})
            stats["expected"] += 1
            hit = next(
                (f for f in unmatched if f.rule_id == item["rule_id"] and item["file"] in f.files()),
                None,
            )
            if hit:
                unmatched.remove(hit)
                tp += 1
                stats["detected"] += 1
            else:
                fn += 1
                missed.append(f"{item['rule_id']} {item['file']}")
        fp = len(unmatched)
        totals["tp"] += tp
        totals["fp"] += fp
        totals["fn"] += fn
        rows.append(
            {
                "fixture": spec["fixture"],
                "vulnerable": spec["vulnerable"],
                "expected": len(spec["expected"]),
                "tp": tp,
                "fp": fp,
                "fn": fn,
                "false_positives": [f"{f.rule_id} {f.primary}" for f in unmatched],
                "missed": missed,
            }
        )
    tp, fp, fn = totals["tp"], totals["fp"], totals["fn"]
    precision = tp / (tp + fp) if tp + fp else 0.0
    recall = tp / (tp + fn) if tp + fn else 0.0
    return {
        "suite": suite,
        "version": __version__,
        "fixtures": len(rows),
        "totals": totals,
        "precision": round(precision, 3),
        "recall": round(recall, 3),
        "by_category": dict(sorted(by_category.items())),
        "secure_fixtures": sum(1 for r in rows if not r["vulnerable"]),
        "secure_fixtures_with_false_positives": sum(1 for r in rows if not r["vulnerable"] and r["fp"]),
        "rows": rows,
    }


SUITE_TEXT = {
    "core": "Core suite: 10 vulnerable and 10 secure fixtures, written together with the checks.",
    "challenge": (
        "Challenge suite: fixtures written after the checks were frozen, using code shapes the "
        "core suite does not. Misses here are known gaps, kept on purpose."
    ),
    "field": (
        "Field suite: original code that reproduces shapes found while running VibeShield on "
        "real Next.js and Supabase projects (pg_dump schemas, Edge Functions, Pages Router "
        "clients, column-level privilege escalation). No third-party code or findings are included."
    ),
}


def suite_markdown(data: dict[str, object]) -> list[str]:
    totals = data["totals"]
    assert isinstance(totals, dict)
    lines = [
        f"## {str(data['suite']).capitalize()} suite",
        "",
        SUITE_TEXT[str(data["suite"])],
        "",
        "| Metric | Value |",
        "|---|---|",
        f"| True positives | {totals['tp']} |",
        f"| False positives | {totals['fp']} |",
        f"| False negatives | {totals['fn']} |",
        f"| Precision | {data['precision']:.3f} |",
        f"| Recall | {data['recall']:.3f} |",
        f"| Secure fixtures with any false positive | {data['secure_fixtures_with_false_positives']} of {data['secure_fixtures']} |",
        "",
        "### Coverage by category",
        "",
        "| Category | Expected | Detected |",
        "|---|---|---|",
    ]
    by_category = data["by_category"]
    assert isinstance(by_category, dict)
    for category, stats in by_category.items():
        lines.append(f"| {category} | {stats['expected']} | {stats['detected']} |")
    lines += [
        "",
        "### Per fixture",
        "",
        "| Fixture | Type | Expected | TP | FP | FN | Notes |",
        "|---|---|---|---|---|---|---|",
    ]
    rows = data["rows"]
    assert isinstance(rows, list)
    for row in rows:
        notes = "; ".join([f"FP: {x}" for x in row["false_positives"]] + [f"missed: {x}" for x in row["missed"]])
        kind = "vulnerable" if row["vulnerable"] else "secure"
        lines.append(
            f"| {row['fixture']} | {kind} | {row['expected']} | {row['tp']} | {row['fp']} | {row['fn']} | {notes or '-'} |"
        )
    lines.append("")
    return lines


def to_markdown(suites: list[dict[str, object]]) -> str:
    lines = [
        "# VibeShield evaluation results",
        "",
        f"VibeShield {suites[0]['version']}, built-in checks only (no external scanners). "
        "Regenerate with `python3 evals/run_eval.py`.",
        "",
    ]
    for data in suites:
        lines += suite_markdown(data)
    lines += [
        "## How to read these numbers",
        "",
        "The core fixtures were written by the same author as the checks, so they measure whether "
        "the checks behave as designed and catch regressions. They are not an estimate of detection "
        "rates on real applications; the challenge suite is a first, small step toward that. Each secure fixture contains a pattern that looks risky but is "
        "protected (a public `using (true)` catalogue, a signature-verified webhook, a post-fetch "
        "ownership check, a SECURITY DEFINER trigger, and so on). New fixtures, especially ones "
        "that currently fail, are the most useful contribution to this project.",
        "",
    ]
    return "\n".join(lines)


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--check", action="store_true", help="compare with the committed results")
    args = parser.parse_args()
    data = [score("core"), score("challenge"), score("field")]
    payload = json.dumps(data, indent=2) + "\n"
    markdown = to_markdown(data)
    if args.check:
        committed = (RESULTS / "results.json").read_text() if (RESULTS / "results.json").exists() else ""
        if committed != payload:
            print(
                "Evaluation results differ from evals/results/results.json. Run python3 evals/run_eval.py and commit."
            )
            print(markdown)
            return 1
        print(markdown)
        return 0
    RESULTS.mkdir(exist_ok=True)
    (RESULTS / "results.json").write_text(payload)
    (RESULTS / "results.md").write_text(markdown)
    print(markdown)
    return 0


if __name__ == "__main__":
    sys.exit(main())
