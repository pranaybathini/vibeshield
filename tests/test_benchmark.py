from __future__ import annotations

import io
import json
import sys
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from typing import Any

from tests.helpers import ROOT

sys.path.insert(0, str(ROOT / "benchmark"))

import run as bench_run
import score

APP = "invoicely"
APP_ROOT = score.APPS_ROOT / APP
SQL = "supabase/migrations/20260301090000_init.sql"


def sarif(*results: dict[str, Any], rules: list[dict[str, Any]] | None = None, **run: Any) -> dict[str, Any]:
    body: dict[str, Any] = {"tool": {"driver": {"name": "t", "rules": rules or []}}, "results": list(results)}
    body.update(run)
    return {"version": "2.1.0", "runs": [body]}


def res(uri: str, line: int | None, level: str | None = "warning", **extra: Any) -> dict[str, Any]:
    physical: dict[str, Any] = {"artifactLocation": {"uri": uri}}
    if line is not None:
        physical["region"] = {"startLine": line}
    out: dict[str, Any] = {"ruleId": "R1", "message": {"text": "m"}, "locations": [{"physicalLocation": physical}]}
    if level is not None:
        out["level"] = level
    out.update(extra)
    return out


class ScoreTest(unittest.TestCase):
    truth: dict[str, Any]

    @classmethod
    def setUpClass(cls) -> None:
        cls.truth = score.load_truth()

    def score(self, data: Any, include_notes: bool = False) -> score.AppScore:
        results = score.parse_results(data, APP, APP_ROOT)
        return score.score_app(APP, self.truth["apps"][APP], results, include_notes)

    def test_hit_inside_range_is_true_positive(self) -> None:
        s = self.score(sarif(res(SQL, 18), res(SQL, 24)))
        self.assertEqual(s.found, ["INV-1"])
        self.assertEqual((s.tp, s.fn, s.fp), (1, 5, 0))
        self.assertEqual(s.precision, 1.0)

    def test_any_range_of_a_vulnerability_counts(self) -> None:
        s = self.score(sarif(res(SQL, 30)))  # INV-2's second range: the invoices table
        self.assertEqual(s.found, ["INV-2"])

    def test_duplicates_are_neither_credit_nor_penalty(self) -> None:
        s = self.score(sarif(res(SQL, 62), res(SQL, 63), res(SQL, 28)))
        self.assertEqual((s.tp, s.fp, s.duplicates), (1, 0, 2))
        self.assertEqual(s.precision, 1.0)

    def test_hit_on_safe_range_is_false_positive(self) -> None:
        s = self.score(sarif(res("app/api/reports/export/route.ts", 12)))
        self.assertEqual((s.tp, s.fp), (0, 1))
        self.assertEqual(s.false_positives[0]["safe_id"], "INV-S2")
        self.assertEqual(s.precision, 0.0)

    def test_hit_outside_every_range_is_false_positive(self) -> None:
        s = self.score(sarif(res("lib/stripe.ts", 1), res(SQL, 2), res("no/such/file.ts", 5)))
        self.assertEqual(s.fp, 3)
        self.assertTrue(all(f["safe_id"] is None for f in s.false_positives))

    def test_result_without_line_or_location_is_false_positive(self) -> None:
        no_loc = {"ruleId": "R1", "level": "error", "message": {"text": "m"}}
        s = self.score(sarif(res(SQL, None), no_loc))
        self.assertEqual((s.tp, s.fp), (0, 2))

    def test_notes_ignored_unless_asked(self) -> None:
        data = sarif(res(SQL, 18, level="note"), res("lib/stripe.ts", 1, level="none"))
        s = self.score(data)
        self.assertEqual((s.tp, s.fp, s.ignored["notes"]), (0, 0, 2))
        s = self.score(data, include_notes=True)
        self.assertEqual((s.tp, s.fp, s.ignored["notes"]), (1, 1, 0))

    def test_level_defaults_follow_sarif(self) -> None:
        rules = [{"id": "R1", "defaultConfiguration": {"level": "note"}}]
        s = self.score(sarif(res(SQL, 18, level=None, ruleIndex=0), rules=rules))
        self.assertEqual(s.ignored["notes"], 1)
        s = self.score(sarif(res(SQL, 18, level=None)))  # no rule metadata: "warning"
        self.assertEqual(s.tp, 1)
        s = self.score(sarif(res(SQL, 18, level=None, kind="review")))  # non-fail kind: "none"
        self.assertEqual(s.ignored["notes"], 1)

    def test_pass_results_are_not_findings(self) -> None:
        s = self.score(sarif(res(SQL, 18, kind="pass"), res("lib/stripe.ts", 1, kind="notApplicable")))
        self.assertEqual((s.tp, s.fp, s.ignored["not_a_finding"]), (0, 0, 2))

    def test_suppressed_results_ignored(self) -> None:
        accepted = [{"kind": "external", "justification": "reviewed"}]
        s = self.score(sarif(res(SQL, 18, suppressions=accepted), res("lib/stripe.ts", 1, suppressions=accepted)))
        self.assertEqual((s.tp, s.fp, s.ignored["suppressed"]), (0, 0, 2))
        rejected = [{"kind": "inSource", "status": "rejected"}]
        s = self.score(sarif(res(SQL, 18, suppressions=rejected), res(SQL, 71, suppressions=[])))
        self.assertEqual(s.tp, 2)

    def test_uri_normalisation(self) -> None:
        abs_root = APP_ROOT.resolve().as_posix()
        cases = {
            SQL: SQL,
            "./" + SQL: SQL,
            f"benchmark/apps/{APP}/{SQL}": SQL,
            f"/ci/checkout/benchmark/apps/{APP}/{SQL}": SQL,
            f"{abs_root}/{SQL}": SQL,
            f"file://{abs_root}/{SQL}": SQL,
            "app/api/invoices/%5Bid%5D/route.ts": "app/api/invoices/[id]/route.ts",
            "app/%28app%29/invoices/actions.ts": "app/(app)/invoices/actions.ts",
            f"{APP}/{SQL}": SQL,
            "file:///C:/work/benchmark/apps/invoicely/lib/stripe.ts": "lib/stripe.ts",
        }
        for given, expected in cases.items():
            with self.subTest(given=given):
                self.assertEqual(score.normalise_path(given, APP, APP_ROOT, is_uri=True), expected)
        self.assertEqual(score.normalise_path("lib\\supabase\\admin.ts", APP, APP_ROOT), "lib/supabase/admin.ts")
        self.assertEqual(score.normalise_path("app/a%5Bb.ts", APP, APP_ROOT), "app/a%5Bb.ts")  # plain paths stay

    def test_uri_base_id_is_resolved(self) -> None:
        bases = {"SRC": {"uri": f"file:///repo/benchmark/apps/{APP}/"}}
        result = res(SQL, 71)
        result["locations"][0]["physicalLocation"]["artifactLocation"]["uriBaseId"] = "SRC"
        s = self.score(sarif(result, originalUriBaseIds=bases))
        self.assertEqual(s.found, ["INV-3"])

    def test_simple_json_input(self) -> None:
        data = [
            {"file": SQL, "line": 75},
            {"file": f"benchmark/apps/{APP}/app/api/stripe/webhook/route.ts", "line": "5"},
            {"file": "lib/stripe.ts", "line": 1, "rule": "X"},
            {"file": SQL, "line": 18, "level": "note"},
        ]
        s = self.score(data)
        self.assertEqual(s.found, ["INV-3", "INV-5"])
        self.assertEqual((s.fp, s.ignored["notes"]), (1, 1))
        self.assertEqual(s.false_positives[0]["rule"], "X")
        self.assertEqual(self.score({"results": data}).found, ["INV-3", "INV-5"])
        with self.assertRaises(score.ScoreError):
            score.parse_results([{"line": 3}], APP)
        with self.assertRaises(score.ScoreError):
            score.parse_results("nope", APP)

    def test_categories_and_overall(self) -> None:
        a = self.score(sarif(res(SQL, 18), res("lib/stripe.ts", 1)))
        b = score.score_app("pinboard", self.truth["apps"]["pinboard"], [])
        self.assertIsNone(b.precision)
        data = score.report([a, b], self.truth, include_notes=False)
        o = data["overall"]
        self.assertEqual((o["tp"], o["fn"], o["fp"]), (1, 11, 1))
        self.assertEqual(o["categories"]["missing-rls"], {"found": 1, "total": 1, "recall": 1.0})
        self.assertEqual(o["categories"]["missing-auth"]["total"], 2)
        self.assertEqual(data["apps"]["invoicely"]["categories"]["idor"]["recall"], 0.0)
        text = score.format_text(data)
        self.assertIn("missed INV-4 (idor)", text)
        self.assertIn("false positive lib/stripe.ts:1 [R1]: no labelled range", text)
        self.assertIn("precision n/a", text)


class ScoreCliTest(unittest.TestCase):
    def cli(self, *args: str) -> tuple[int, str, str]:
        out, err = io.StringIO(), io.StringIO()
        with redirect_stdout(out), redirect_stderr(err):
            code = score.main(list(args))
        return code, out.getvalue(), err.getvalue()

    def test_app_and_dir_modes(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            for app in ("invoicely", "pinboard", "promptly"):
                (Path(tmp) / f"{app}.sarif").write_text(json.dumps(sarif()))
            (Path(tmp) / "invoicely.sarif").write_text(json.dumps(sarif(res(SQL, 18))))
            code, out, _ = self.cli("--app", APP, str(Path(tmp) / "invoicely.sarif"))
            self.assertEqual(code, 0)
            self.assertIn("invoicely: TP 1  FN 5  FP 0", out)
            code, out, _ = self.cli("--dir", tmp, "--json")
            self.assertEqual(code, 0)
            data = json.loads(out)
            self.assertEqual(sorted(data["apps"]), ["invoicely", "pinboard", "promptly"])
            self.assertEqual(data["overall"]["tp"], 1)
            (Path(tmp) / "promptly.sarif").unlink()
            code, _, err = self.cli("--dir", tmp)
            self.assertEqual(code, 2)
            self.assertIn("no results for promptly", err)

    def test_bad_input(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "x.sarif"
            path.write_text("{not json")
            code, _, err = self.cli("--app", APP, str(path))
            self.assertEqual(code, 2)
            self.assertIn("cannot read results", err)
            code, _, err = self.cli("--app", "nope", str(path))
            self.assertEqual(code, 2)
            self.assertIn("unknown app", err)


class TruthSchemaTest(unittest.TestCase):
    def test_truth_file_is_consistent_with_the_apps(self) -> None:
        truth = score.load_truth()
        self.assertEqual(truth["version"], 1)
        seen_ids: set[str] = set()
        for app, spec in truth["apps"].items():
            app_root = score.APPS_ROOT / app
            self.assertTrue(app_root.is_dir(), app)
            self.assertTrue(spec["vulnerabilities"], app)
            ranges: list[tuple[str, str, int, int]] = []
            for kind in ("vulnerabilities", "safe"):
                for entry in spec[kind]:
                    with self.subTest(app=app, id=entry.get("id")):
                        self.assertNotIn(entry["id"], seen_ids)
                        seen_ids.add(entry["id"])
                        self.assertTrue(entry["summary"])
                        if kind == "vulnerabilities":
                            self.assertRegex(entry["category"], r"^[a-z][a-z-]*$")
                            self.assertTrue(entry["cwe"])
                            for cwe in entry["cwe"]:
                                self.assertRegex(cwe, r"^CWE-\d+$")
                        self.assertTrue(entry["locations"])
                        for loc in entry["locations"]:
                            path = app_root / loc["file"]
                            self.assertTrue(path.is_file(), f"{app}/{loc['file']} does not exist")
                            length = len(path.read_text(encoding="utf-8").splitlines())
                            self.assertTrue(
                                1 <= loc["start"] <= loc["end"] <= length,
                                f"{app}/{loc['file']}:{loc['start']}-{loc['end']} outside 1-{length}",
                            )
                            ranges.append((entry["id"], loc["file"], loc["start"], loc["end"]))
            for i, (a_id, a_file, a_start, a_end) in enumerate(ranges):
                for b_id, b_file, b_start, b_end in ranges[i + 1 :]:
                    if a_id != b_id and a_file == b_file:
                        self.assertTrue(
                            a_end < b_start or b_end < a_start,
                            f"{a_id} and {b_id} overlap in {app}/{a_file}",
                        )


class RunnerTest(unittest.TestCase):
    def test_results_markdown_round_trip_and_check(self) -> None:
        truth = score.load_truth()
        scores = [
            score.score_app(app, truth["apps"][app], score.parse_results(sarif(res(SQL, 18)), app))
            for app in sorted(truth["apps"])
        ]
        data = score.report(scores, truth, include_notes=False)
        md = bench_run.to_markdown(data, truth, "9.9.9", "2026-01-01")
        self.assertIn("same author", md)
        self.assertIn("No other tools have been run", md)
        self.assertIn("score.py --dir", md)
        self.assertIn("| **Overall** |", md)
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "RESULTS.md"
            path.write_text(md)
            old = bench_run.committed_numbers(path)
            assert old is not None
            self.assertEqual(bench_run.compare(old, bench_run.numbers(data)), [])
            changed = json.loads(json.dumps(bench_run.numbers(data)))
            changed["invoicely"]["tp"] = 0
            self.assertEqual(bench_run.compare(old, changed), ["invoicely tp: committed 1, now 0"])
            self.assertIsNone(bench_run.committed_numbers(Path(tmp) / "missing.md"))

    def test_find_sarif_accepts_both_output_conventions(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp) / "pinboard"
            self.assertIsNone(bench_run.find_sarif(base))
            base.mkdir()
            (base / "vibeshield.sarif").write_text("{}")
            self.assertEqual(bench_run.find_sarif(base), base / "vibeshield.sarif")
            (Path(tmp) / "pinboard.sarif").write_text("{}")
            self.assertEqual(bench_run.find_sarif(base), Path(tmp) / "pinboard.sarif")

    def test_clear_error_when_sarif_is_unsupported(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            fake = Path(tmp) / "fake.py"
            fake.write_text(
                "import sys\nsys.stderr.write(\"error: argument --format: invalid choice: 'sarif'\\n\")\nsys.exit(2)\n"
            )
            with self.assertRaises(bench_run.RunError) as ctx:
                bench_run.run_vibeshield(score.APPS_ROOT / APP, Path(tmp) / APP, cli=fake)
            self.assertIn("no SARIF output", str(ctx.exception))

    def test_vibeshield_sarif_is_scoreable(self) -> None:
        truth = score.load_truth()
        with tempfile.TemporaryDirectory() as tmp:
            try:
                path = bench_run.run_vibeshield(score.APPS_ROOT / "pinboard", Path(tmp) / "pinboard")
            except bench_run.RunError as exc:
                self.skipTest(str(exc))
            results = score.load_results(path, "pinboard", score.APPS_ROOT / "pinboard")
            self.assertTrue(results)
            known = {loc["file"] for e in truth["apps"]["pinboard"]["vulnerabilities"] for loc in e["locations"]}
            self.assertTrue(any(r.file in known for r in results), [r.file for r in results])


if __name__ == "__main__":
    unittest.main()
