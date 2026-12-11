#!/usr/bin/env python3
"""Score any static analysis tool against the VibeShield benchmark.

The benchmark apps under benchmark/apps contain planted vulnerabilities and
safe lookalikes, both listed with file and line ranges in benchmark/truth.json.
This script reads a tool's results for one app (SARIF 2.1.0, or a plain JSON
list of {"file": ..., "line": ...}) and counts:

* true positives: planted vulnerabilities with at least one result inside one
  of their ranges (a vulnerability counts once however many results hit it);
* false negatives: planted vulnerabilities no result hit;
* false positives: results that hit a safe range or no labelled range at all.

Results with level "note" or "none" are ignored unless --include-notes is
given, and results suppressed in SARIF are always ignored. Matching uses the
location only, never the rule or message, so any tool can be scored.

Usage:
    python benchmark/score.py --app invoicely results.sarif
    python benchmark/score.py --dir DIR          # DIR/<app>.sarif for every app
    python benchmark/score.py --dir DIR --json
"""

from __future__ import annotations

import argparse
import json
import posixpath
import re
import sys
import urllib.parse
from collections.abc import Iterable, Mapping
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

HERE = Path(__file__).resolve().parent
TRUTH_PATH = HERE / "truth.json"
APPS_ROOT = HERE / "apps"

NOTE_LEVELS = frozenset({"note", "none"})
NOT_A_FINDING_KINDS = frozenset({"pass", "notApplicable"})
RESULT_SUFFIXES = (".sarif", ".sarif.json", ".json")


class ScoreError(Exception):
    """Bad input: unreadable results, unknown app, malformed truth file."""


@dataclass(frozen=True)
class Result:
    """One reported finding, reduced to what scoring needs."""

    file: str | None
    line: int | None
    level: str = "warning"
    rule: str = ""
    suppressed: bool = False
    not_a_finding: bool = False

    def where(self) -> str:
        if self.file is None:
            return "(no location)"
        return f"{self.file}:{self.line}" if self.line is not None else f"{self.file}:(no line)"


@dataclass(frozen=True)
class Range:
    owner: str
    file: str
    start: int
    end: int

    def contains(self, file: str | None, line: int | None) -> bool:
        return file == self.file and line is not None and self.start <= line <= self.end


@dataclass
class AppScore:
    app: str
    tp: int = 0
    fn: int = 0
    fp: int = 0
    found: list[str] = field(default_factory=list)
    missed: list[dict[str, str]] = field(default_factory=list)
    false_positives: list[dict[str, Any]] = field(default_factory=list)
    duplicates: int = 0
    ignored: dict[str, int] = field(default_factory=lambda: {"notes": 0, "suppressed": 0, "not_a_finding": 0})
    categories: dict[str, dict[str, int]] = field(default_factory=dict)

    @property
    def recall(self) -> float | None:
        return _ratio(self.tp, self.tp + self.fn)

    @property
    def precision(self) -> float | None:
        return _ratio(self.tp, self.tp + self.fp)

    def to_dict(self) -> dict[str, Any]:
        return {
            "tp": self.tp,
            "fn": self.fn,
            "fp": self.fp,
            "recall": _round(self.recall),
            "precision": _round(self.precision),
            "categories": _category_dict(self.categories),
            "found": self.found,
            "missed": self.missed,
            "false_positives": self.false_positives,
            "duplicate_hits": self.duplicates,
            "ignored": self.ignored,
        }


def _ratio(num: int, den: int) -> float | None:
    return num / den if den else None


def _round(value: float | None) -> float | None:
    return None if value is None else round(value, 4)


def _category_dict(categories: Mapping[str, Mapping[str, int]]) -> dict[str, dict[str, Any]]:
    return {
        name: {"found": c["found"], "total": c["total"], "recall": _round(_ratio(c["found"], c["total"]))}
        for name, c in sorted(categories.items())
    }


# --------------------------------------------------------------------------- truth


def load_truth(path: Path = TRUTH_PATH) -> dict[str, Any]:
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise ScoreError(f"cannot read truth file {path}: {exc}") from exc
    if not isinstance(data, dict) or data.get("version") != 1 or not isinstance(data.get("apps"), dict):
        raise ScoreError(f"{path} is not a version 1 truth file")
    return data


def _ranges(entries: Iterable[Mapping[str, Any]]) -> list[Range]:
    return [
        Range(str(e["id"]), str(loc["file"]), int(loc["start"]), int(loc["end"]))
        for e in entries
        for loc in e["locations"]
    ]


# --------------------------------------------------------------------------- input


def normalise_path(path: str, app: str, app_root: Path | None = None, *, is_uri: bool = False) -> str:
    """Turn whatever path a tool reported into a path relative to the app root."""
    text = path.strip()
    if is_uri:
        if text.lower().startswith("file:"):
            text = urllib.parse.urlsplit(text).path
        text = urllib.parse.unquote(text)
    text = text.replace("\\", "/")
    if re.match(r"^/[A-Za-z]:/", text):  # file:///C:/... on Windows
        text = text[1:]

    marker = f"benchmark/apps/{app}/"
    index = text.rfind(marker)
    if index != -1 and (index == 0 or text[index - 1] == "/"):
        return _clean(text[index + len(marker) :])

    if app_root is not None and (text.startswith("/") or re.match(r"^[A-Za-z]:/", text)):
        for root in {app_root.as_posix().rstrip("/"), app_root.resolve().as_posix().rstrip("/")}:
            if text.startswith(root + "/"):
                return _clean(text[len(root) + 1 :])

    cleaned = _clean(text)
    prefix = f"{app}/"
    if app_root is not None and cleaned.startswith(prefix):
        rest = cleaned[len(prefix) :]
        if not (app_root / cleaned).exists() and (app_root / rest).exists():
            return rest
    return cleaned


def _clean(text: str) -> str:
    text = posixpath.normpath(text) if text else text
    while text.startswith("./"):
        text = text[2:]
    return "" if text == "." else text


def _sarif_rule_levels(run: Mapping[str, Any]) -> tuple[dict[str, str], list[str | None]]:
    by_id: dict[str, str] = {}
    by_index: list[str | None] = []
    driver = run.get("tool", {}).get("driver", {}) if isinstance(run.get("tool"), dict) else {}
    rules = driver.get("rules", []) if isinstance(driver, dict) else []
    for rule in rules if isinstance(rules, list) else []:
        level = None
        if isinstance(rule, dict):
            config = rule.get("defaultConfiguration")
            if isinstance(config, dict) and isinstance(config.get("level"), str):
                level = config["level"]
            if level and isinstance(rule.get("id"), str):
                by_id[rule["id"]] = level
        by_index.append(level)
    return by_id, by_index


def _sarif_level(result: Mapping[str, Any], by_id: Mapping[str, str], by_index: list[str | None]) -> str:
    level = result.get("level")
    if isinstance(level, str):
        return level
    kind = result.get("kind", "fail")
    if kind != "fail":
        return "none"  # SARIF 3.27.10: non-failure kinds default to level "none"
    index = result.get("ruleIndex")
    if isinstance(index, int) and 0 <= index < len(by_index) and by_index[index]:
        return str(by_index[index])
    rule_id = result.get("ruleId")
    if isinstance(rule_id, str) and rule_id in by_id:
        return by_id[rule_id]
    return "warning"


def _is_suppressed(result: Mapping[str, Any]) -> bool:
    suppressions = result.get("suppressions")
    if not isinstance(suppressions, list) or not suppressions:
        return False
    # A suppression whose status is "rejected" is not in effect (SARIF 3.35.3).
    return any(not isinstance(s, dict) or s.get("status") != "rejected" for s in suppressions)


def _sarif_results(data: Mapping[str, Any], app: str, app_root: Path | None) -> list[Result]:
    runs = data.get("runs")
    if not isinstance(runs, list):
        raise ScoreError("SARIF file has no runs")
    out: list[Result] = []
    for run in runs:
        if not isinstance(run, dict):
            continue
        by_id, by_index = _sarif_rule_levels(run)
        raw_bases = run.get("originalUriBaseIds")
        bases: Mapping[str, Any] = raw_bases if isinstance(raw_bases, dict) else {}
        for item in run.get("results") or []:
            if not isinstance(item, dict):
                continue
            file, line = _sarif_location(item, bases, app, app_root)
            rule = item.get("ruleId") if isinstance(item.get("ruleId"), str) else ""
            out.append(
                Result(
                    file=file,
                    line=line,
                    level=_sarif_level(item, by_id, by_index),
                    rule=str(rule),
                    suppressed=_is_suppressed(item),
                    not_a_finding=item.get("kind") in NOT_A_FINDING_KINDS,
                )
            )
    return out


def _sarif_location(
    item: Mapping[str, Any], bases: Mapping[str, Any], app: str, app_root: Path | None
) -> tuple[str | None, int | None]:
    locations = item.get("locations")
    if not isinstance(locations, list) or not locations or not isinstance(locations[0], dict):
        return None, None
    physical = locations[0].get("physicalLocation")
    if not isinstance(physical, dict):
        return None, None
    artifact = physical.get("artifactLocation")
    uri = artifact.get("uri") if isinstance(artifact, dict) else None
    if not isinstance(uri, str) or not uri:
        return None, None
    base_id = artifact.get("uriBaseId") if isinstance(artifact, dict) else None
    base = bases.get(base_id) if isinstance(base_id, str) else None
    if isinstance(base, dict) and isinstance(base.get("uri"), str) and not urllib.parse.urlsplit(uri).scheme:
        uri = base["uri"].rstrip("/") + "/" + uri.lstrip("/")
    region = physical.get("region")
    line = region.get("startLine") if isinstance(region, dict) else None
    valid = isinstance(line, int) and not isinstance(line, bool)
    return normalise_path(uri, app, app_root, is_uri=True), line if valid else None


def _simple_results(items: list[Any], app: str, app_root: Path | None) -> list[Result]:
    out: list[Result] = []
    for item in items:
        if not isinstance(item, dict) or not isinstance(item.get("file"), str):
            raise ScoreError('simple results must be a list of {"file": ..., "line": ...} objects')
        line = item.get("line")
        if isinstance(line, bool):
            line = None
        if isinstance(line, str) and line.isdigit():
            line = int(line)
        level = item.get("level", "warning")
        out.append(
            Result(
                file=normalise_path(item["file"], app, app_root),
                line=line if isinstance(line, int) else None,
                level=level if isinstance(level, str) else "warning",
                rule=str(item.get("rule", item.get("rule_id", ""))),
            )
        )
    return out


def parse_results(data: Any, app: str, app_root: Path | None = None) -> list[Result]:
    """Parse already-loaded JSON: a SARIF log, a list of {file, line}, or {"results": [...]}."""
    if isinstance(data, dict) and "runs" in data:
        return _sarif_results(data, app, app_root)
    if isinstance(data, dict) and isinstance(data.get("results"), list):
        return _simple_results(data["results"], app, app_root)
    if isinstance(data, list):
        return _simple_results(data, app, app_root)
    raise ScoreError("results are neither SARIF nor a JSON list of {file, line}")


def load_results(path: Path, app: str, app_root: Path | None = None) -> list[Result]:
    try:
        data = json.loads(path.read_text(encoding="utf-8-sig"))
    except (OSError, json.JSONDecodeError) as exc:
        raise ScoreError(f"cannot read results {path}: {exc}") from exc
    try:
        return parse_results(data, app, app_root)
    except ScoreError as exc:
        raise ScoreError(f"{path}: {exc}") from exc


# --------------------------------------------------------------------------- scoring


def score_app(
    app: str, truth_app: Mapping[str, Any], results: Iterable[Result], include_notes: bool = False
) -> AppScore:
    vulns = list(truth_app["vulnerabilities"])
    vuln_ranges = _ranges(vulns)
    safe_ranges = _ranges(truth_app.get("safe", []))
    score = AppScore(app)
    for vuln in vulns:
        stats = score.categories.setdefault(str(vuln["category"]), {"found": 0, "total": 0})
        stats["total"] += 1

    found: set[str] = set()
    for result in results:
        if result.suppressed:
            score.ignored["suppressed"] += 1
            continue
        if result.not_a_finding:
            score.ignored["not_a_finding"] += 1
            continue
        if result.level in NOTE_LEVELS and not include_notes:
            score.ignored["notes"] += 1
            continue
        hits = {r.owner for r in vuln_ranges if r.contains(result.file, result.line)}
        if hits:
            new = hits - found
            if new:
                found |= new
            else:
                score.duplicates += 1
            continue
        safe = next((r.owner for r in safe_ranges if r.contains(result.file, result.line)), None)
        score.false_positives.append(
            {"file": result.file, "line": result.line, "rule": result.rule, "level": result.level, "safe_id": safe}
        )

    for vuln in vulns:
        vid, category = str(vuln["id"]), str(vuln["category"])
        if vid in found:
            score.found.append(vid)
            score.categories[category]["found"] += 1
        else:
            score.missed.append({"id": vid, "category": category, "summary": str(vuln.get("summary", ""))})
    score.tp = len(score.found)
    score.fn = len(score.missed)
    score.fp = len(score.false_positives)
    return score


def overall(scores: Iterable[AppScore]) -> dict[str, Any]:
    tp = fn = fp = 0
    categories: dict[str, dict[str, int]] = {}
    for s in scores:
        tp, fn, fp = tp + s.tp, fn + s.fn, fp + s.fp
        for name, c in s.categories.items():
            total = categories.setdefault(name, {"found": 0, "total": 0})
            total["found"] += c["found"]
            total["total"] += c["total"]
    return {
        "tp": tp,
        "fn": fn,
        "fp": fp,
        "recall": _round(_ratio(tp, tp + fn)),
        "precision": _round(_ratio(tp, tp + fp)),
        "categories": _category_dict(categories),
    }


def report(scores: list[AppScore], truth: Mapping[str, Any], include_notes: bool) -> dict[str, Any]:
    return {
        "truth_version": truth["version"],
        "include_notes": include_notes,
        "apps": {s.app: s.to_dict() for s in scores},
        "overall": overall(scores),
    }


def score_dir(
    directory: Path,
    truth: Mapping[str, Any],
    apps_root: Path = APPS_ROOT,
    include_notes: bool = False,
    apps: Iterable[str] | None = None,
) -> list[AppScore]:
    scores = []
    for app in apps if apps is not None else sorted(truth["apps"]):
        path = find_results_file(directory, app)
        if path is None:
            names = ", ".join(app + s for s in RESULT_SUFFIXES)
            raise ScoreError(f"no results for {app} in {directory} (looked for {names})")
        results = load_results(path, app, apps_root / app)
        scores.append(score_app(app, truth["apps"][app], results, include_notes))
    return scores


def find_results_file(directory: Path, app: str) -> Path | None:
    for suffix in RESULT_SUFFIXES:
        candidate = directory / f"{app}{suffix}"
        if candidate.is_file():
            return candidate
    return None


# --------------------------------------------------------------------------- output


def pct(value: float | None) -> str:
    return "n/a" if value is None else f"{value * 100:.1f}%"


def format_text(data: Mapping[str, Any]) -> str:
    lines: list[str] = []
    for app, s in data["apps"].items():
        lines.append(
            f"{app}: TP {s['tp']}  FN {s['fn']}  FP {s['fp']}  "
            f"recall {pct(s['recall'])}  precision {pct(s['precision'])}"
        )
        for m in s["missed"]:
            lines.append(f"  missed {m['id']} ({m['category']}): {m['summary']}")
        for f in s["false_positives"]:
            where = f["file"] or "(no location)"
            if f["file"] and f["line"] is not None:
                where += f":{f['line']}"
            label = f"safe pattern {f['safe_id']}" if f["safe_id"] else "no labelled range"
            rule = f" [{f['rule']}]" if f["rule"] else ""
            lines.append(f"  false positive {where}{rule}: {label}")
        ignored = {k: v for k, v in s["ignored"].items() if v}
        extras = [f"{v} {k.replace('_', ' ')}" for k, v in ignored.items()]
        if s["duplicate_hits"]:
            extras.append(f"{s['duplicate_hits']} duplicate hits")
        if extras:
            lines.append(f"  not scored: {', '.join(extras)}")
    if len(data["apps"]) > 1:
        o = data["overall"]
        lines.append(
            f"overall: TP {o['tp']}  FN {o['fn']}  FP {o['fp']}  "
            f"recall {pct(o['recall'])}  precision {pct(o['precision'])}"
        )
    lines.append("recall by category:")
    for name, c in data["overall"]["categories"].items():
        lines.append(f"  {name}: {c['found']}/{c['total']}")
    if not data["include_notes"]:
        lines.append('(results with level "note" or "none" ignored; pass --include-notes to score them)')
    return "\n".join(lines)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Score a tool's SARIF or JSON results against benchmark/truth.json.")
    source = parser.add_mutually_exclusive_group(required=True)
    source.add_argument("--app", help="score one app; give its results file as the positional argument")
    source.add_argument("--dir", type=Path, help="directory holding <app>.sarif (or <app>.json) for every app")
    parser.add_argument("results", nargs="?", type=Path, help="results file for --app")
    parser.add_argument("--truth", type=Path, default=TRUTH_PATH, help="truth file (default: benchmark/truth.json)")
    parser.add_argument("--apps-root", type=Path, default=APPS_ROOT, help="directory holding the apps")
    parser.add_argument("--include-notes", action="store_true", help='also score results with level "note"/"none"')
    parser.add_argument("--json", action="store_true", help="print machine-readable JSON")
    args = parser.parse_args(argv)

    try:
        truth = load_truth(args.truth)
        if args.app:
            if args.results is None:
                parser.error("--app needs a results file")
            if args.app not in truth["apps"]:
                raise ScoreError(f"unknown app {args.app!r}; known: {', '.join(sorted(truth['apps']))}")
            results = load_results(args.results, args.app, args.apps_root / args.app)
            scores = [score_app(args.app, truth["apps"][args.app], results, args.include_notes)]
        else:
            if args.results is not None:
                parser.error("--dir takes no results file")
            scores = score_dir(args.dir, truth, args.apps_root, args.include_notes)
    except ScoreError as exc:
        print(f"score.py: {exc}", file=sys.stderr)
        return 2

    data = report(scores, truth, args.include_notes)
    print(json.dumps(data, indent=2) if args.json else format_text(data))
    return 0


if __name__ == "__main__":
    sys.exit(main())
