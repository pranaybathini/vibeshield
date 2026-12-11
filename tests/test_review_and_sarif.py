"""Fingerprints, SARIF output, baselines and second-opinion verdicts."""

from __future__ import annotations

import contextlib
import io
import json
import tempfile
import unittest
from pathlib import Path

from tests.helpers import FIXTURES, make_tree
from vibeshield.audit import run_audit
from vibeshield.catalog import RULES
from vibeshield.cli import main
from vibeshield.report import to_markdown, to_sarif

MIGRATION = """
create table public.notes (
  id uuid primary key,
  user_id uuid references auth.users (id),
  body text
);
create table public.drafts (
  id uuid primary key,
  user_id uuid references auth.users (id),
  body text
);
"""


def run_cli(*args: str) -> tuple[int, str, str]:
    out, err = io.StringIO(), io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
        code = main(list(args))
    return code, out.getvalue(), err.getvalue()


class FingerprintTests(unittest.TestCase):
    def test_stable_when_lines_shift(self) -> None:
        with make_tree({"supabase/migrations/1_init.sql": MIGRATION}) as before:
            first = {f.rule_id + f.primary.file: f.fingerprint for f in run_audit(Path(before)).findings}
        shifted = "-- a comment\n-- another\n" + MIGRATION
        with make_tree({"supabase/migrations/1_init.sql": shifted}) as after:
            result = run_audit(Path(after))
            second = {f.rule_id + f.primary.file: f.fingerprint for f in result.findings}
            lines = sorted(f.primary.line for f in result.findings)
        self.assertTrue(first)
        self.assertEqual(sorted(first.values()), sorted(second.values()))
        self.assertGreater(lines[0], 2)

    def test_fingerprints_are_unique(self) -> None:
        result = run_audit(FIXTURES / "v06-frontend-only-authz")
        prints = [f.fingerprint for f in result.findings]
        self.assertTrue(all(prints))
        self.assertEqual(len(prints), len(set(prints)))

    def test_identical_lines_get_suffixes(self) -> None:
        from vibeshield.model import Finding, Location
        from vibeshield.review import fingerprint_findings

        def finding() -> Finding:
            return Finding(
                rule_id="VS-RLS-001",
                title="t",
                category="rls",
                severity="high",
                confidence="high",
                classification="Likely",
                locations=[Location("a.sql", 1)],
                evidence=[],
                root_cause="",
                attack_scenario="",
                preconditions=[],
                impact="",
                remediation="",
                verification="",
            )

        with make_tree({"a.sql": "create table x ();\n"}) as tmp:
            items = [finding(), finding()]
            fingerprint_findings(Path(tmp), items)
        self.assertNotEqual(items[0].fingerprint, items[1].fingerprint)
        self.assertTrue(items[1].fingerprint.endswith(":2"))


class SarifTests(unittest.TestCase):
    def test_structure(self) -> None:
        result = run_audit(FIXTURES / "v06-frontend-only-authz")
        doc = json.loads(to_sarif(result))
        self.assertEqual(doc["version"], "2.1.0")
        self.assertIn("sarif-2.1.0", doc["$schema"])
        run = doc["runs"][0]
        rules = run["tool"]["driver"]["rules"]
        ids = [r["id"] for r in rules]
        self.assertEqual(len(ids), len(set(ids)))
        for rule in rules:
            self.assertIn("security-severity", rule["properties"])
            float(rule["properties"]["security-severity"])
            self.assertIn("security", rule["properties"]["tags"])
        self.assertEqual(len(run["results"]), len(result.findings))
        for res in run["results"]:
            self.assertEqual(ids[res["ruleIndex"]], res["ruleId"])
            self.assertIn(res["level"], {"error", "warning", "note"})
            self.assertTrue(res["partialFingerprints"]["vibeshield/v1"])
            for loc in res["locations"] + res.get("relatedLocations", []):
                phys = loc["physicalLocation"]
                self.assertIsInstance(phys["region"]["startLine"], int)
                uri = phys["artifactLocation"]["uri"]
                self.assertFalse(uri.startswith("/") or "://" in uri, uri)
                self.assertTrue((result.root / uri).is_file(), uri)

    def test_levels_follow_severity(self) -> None:
        doc = json.loads(to_sarif(run_audit(FIXTURES / "v09-rpc-definer")))
        levels = {r["ruleId"]: r["level"] for r in doc["runs"][0]["results"]}
        self.assertEqual(levels["VS-RPC-001"], "error")
        self.assertEqual(RULES["VS-RPC-001"].severity, "high")

    def test_uris_relative_to_base(self) -> None:
        result = run_audit(FIXTURES / "v09-rpc-definer")
        doc = json.loads(to_sarif(result, base=FIXTURES.parent))
        uri = doc["runs"][0]["results"][0]["locations"][0]["physicalLocation"]["artifactLocation"]["uri"]
        self.assertTrue(uri.startswith("fixtures/v09-rpc-definer/"), uri)

    def test_deterministic(self) -> None:
        one = to_sarif(run_audit(FIXTURES / "v03-idor-cross-file"))
        two = to_sarif(run_audit(FIXTURES / "v03-idor-cross-file"))
        self.assertEqual(one, two)


class BaselineTests(unittest.TestCase):
    def test_new_and_unchanged(self) -> None:
        with make_tree({"supabase/migrations/1_init.sql": MIGRATION}) as tmp, tempfile.TemporaryDirectory() as out:
            baseline = Path(out) / "baseline.json"
            code, _, _ = run_cli("baseline", tmp, "-o", str(baseline))
            self.assertEqual(code, 0)
            self.assertEqual(run_cli("audit", tmp, "--baseline", str(baseline), "--fail-on", "high")[0], 0)

            extra = "create table public.secrets (id uuid primary key, user_id uuid, token text);\n"
            sql = Path(tmp) / "supabase/migrations/2_more.sql"
            sql.write_text(extra)
            code, stdout, _ = run_cli(
                "audit", tmp, "--baseline", str(baseline), "--fail-on", "high", "--format", "sarif"
            )
            self.assertEqual(code, 2)
            states = {
                r["locations"][0]["physicalLocation"]["artifactLocation"]["uri"].rsplit("/", 1)[-1] + r["baselineState"]
                for r in json.loads(stdout)["runs"][0]["results"]
            }
            self.assertIn("2_more.sqlnew", states)
            self.assertIn("1_init.sqlunchanged", states)

    def test_earlier_json_report_works_as_baseline(self) -> None:
        with make_tree({"supabase/migrations/1_init.sql": MIGRATION}) as tmp, tempfile.TemporaryDirectory() as out:
            code, _, _ = run_cli("audit", tmp, "--format", "json", "--output", out)
            self.assertEqual(code, 0)
            report = Path(out) / "vibeshield-report.json"
            code, stdout, _ = run_cli("audit", tmp, "--baseline", str(report), "--fail-on", "low")
            self.assertEqual(code, 0)
            self.assertIn("0 new", stdout)

    def test_bad_baseline_is_a_clean_error(self) -> None:
        with make_tree({"x.sql": "select 1;\n", "bad.json": "{not json", "list.json": "[]"}) as tmp:
            for name in ("bad.json", "list.json", "missing.json"):
                code, _, err = run_cli("audit", tmp, "--baseline", str(Path(tmp) / name))
                self.assertEqual(code, 1, name)
                self.assertTrue(err.startswith("vibeshield: "), err)
                self.assertNotIn("Traceback", err)


class VerdictTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = make_tree({"supabase/migrations/1_init.sql": MIGRATION})
        self.root = Path(self.tmp.name)
        findings = run_audit(self.root).findings
        self.notes = next(f for f in findings if "notes" in f.title or "notes" in " ".join(f.evidence))
        self.drafts = next(f for f in findings if f is not self.notes and f.rule_id == self.notes.rule_id)

    def tearDown(self) -> None:
        self.tmp.cleanup()

    def verdicts(self, *items: dict[str, object]) -> str:
        path = self.root / "verdicts.json"
        path.write_text(json.dumps({"verdicts": list(items)}))
        return str(path)

    def test_effects(self) -> None:
        trace = ["supabase/migrations/1_init.sql:1 table created, no RLS anywhere"]
        path = self.verdicts(
            {"fingerprint": self.notes.fingerprint, "verdict": "confirmed", "reason": "No RLS.", "trace": trace},
            {"fingerprint": self.drafts.fingerprint, "verdict": "rejected", "reason": "Not exposed.", "trace": trace},
        )
        code, stdout, _ = run_cli("audit", str(self.root), "--verdicts", path, "--format", "json", "--fail-on", "high")
        self.assertEqual(code, 2)
        doc = json.loads(stdout)
        kept = {f["fingerprint"]: f for f in doc["findings"]}
        self.assertEqual(kept[self.notes.fingerprint]["classification"], "Confirmed")
        self.assertEqual(kept[self.notes.fingerprint]["verdict"], "confirmed")
        self.assertNotIn(self.drafts.fingerprint, kept)
        self.assertEqual([f["fingerprint"] for f in doc["rejected"]], [self.drafts.fingerprint])

        _, sarif, _ = run_cli("audit", str(self.root), "--verdicts", path, "--format", "sarif")
        results = json.loads(sarif)["runs"][0]["results"]
        suppressed = [r for r in results if r.get("suppressions")]
        self.assertEqual(len(suppressed), 1)
        self.assertEqual(suppressed[0]["suppressions"][0]["justification"], "Not exposed.")

        _, md, _ = run_cli("audit", str(self.root), "--verdicts", path)
        self.assertIn("## Rejected by second opinion", md)
        self.assertIn("Not exposed.", md)

    def test_rejected_findings_do_not_fail_the_gate(self) -> None:
        trace = ["supabase/migrations/1_init.sql:2"]
        items = [
            {"fingerprint": f.fingerprint, "verdict": "rejected", "reason": "Fine.", "trace": trace}
            for f in run_audit(self.root).findings
        ]
        code, _, _ = run_cli("audit", str(self.root), "--verdicts", self.verdicts(*items), "--fail-on", "low")
        self.assertEqual(code, 0)

    def test_needs_validation(self) -> None:
        path = self.verdicts({"fingerprint": self.notes.fingerprint, "verdict": "needs_validation", "reason": "?"})
        _, stdout, _ = run_cli("audit", str(self.root), "--verdicts", path, "--format", "json")
        kept = {f["fingerprint"]: f for f in json.loads(stdout)["findings"]}
        self.assertEqual(kept[self.notes.fingerprint]["classification"], "Unverified")

    def test_fabricated_traces_are_ignored(self) -> None:
        outside = Path(tempfile.mkdtemp(prefix="vibeshield-outside-")) / "elsewhere.sql"
        outside.write_text("select 1;\n")
        self.addCleanup(outside.parent.rmdir)
        self.addCleanup(outside.unlink)
        rel_outside = Path("..") / outside.parent.name / outside.name
        bad_traces = [
            ["app/missing.ts:3 the check"],
            ["supabase/migrations/1_init.sql:999 past the end"],
            [f"{rel_outside.as_posix()}:1 outside"],
            ["no line number here"],
        ]
        for trace in bad_traces:
            path = self.verdicts(
                {"fingerprint": self.notes.fingerprint, "verdict": "rejected", "reason": "x", "trace": trace}
            )
            _, stdout, _ = run_cli("audit", str(self.root), "--verdicts", path, "--format", "json")
            doc = json.loads(stdout)
            self.assertEqual(doc["rejected"], [], trace)
            notes = [n for n in doc["coverage"]["notes"] if "ignored" in n]
            self.assertTrue(notes, trace)
            if "outside" in trace[0]:
                self.assertIn("outside the project", notes[0])

    def test_stale_fingerprint_is_noted(self) -> None:
        path = self.verdicts({"fingerprint": "0" * 20, "verdict": "needs_validation", "reason": "old"})
        _, stdout, _ = run_cli("audit", str(self.root), "--verdicts", path, "--format", "json")
        self.assertTrue(any("stale" in n for n in json.loads(stdout)["coverage"]["notes"]))

    def test_invalid_verdict_files(self) -> None:
        cases = [
            {"verdicts": [{"fingerprint": "a", "verdict": "maybe", "reason": "r"}]},
            {"verdicts": [{"fingerprint": "a", "verdict": "confirmed", "reason": "r"}]},
            {"verdicts": [{"fingerprint": "a", "verdict": "rejected", "reason": ""}]},
            {"nothing": []},
        ]
        for case in cases:
            path = self.root / "v.json"
            path.write_text(json.dumps(case))
            code, _, err = run_cli("audit", str(self.root), "--verdicts", str(path))
            self.assertEqual(code, 1, case)
            self.assertNotIn("Traceback", err)

    def test_markdown_shows_baseline_state(self) -> None:
        result = run_audit(self.root)
        for f in result.findings:
            f.baseline_state = "new"
        self.assertIn("· New", to_markdown(result))


class FixCommandTests(unittest.TestCase):
    def test_fix_command(self) -> None:
        try:
            import vibeshield.fixes  # noqa: F401
        except ImportError:
            self.skipTest("vibeshield.fixes is not available yet")
        with make_tree({"supabase/migrations/1_init.sql": MIGRATION}) as tmp, tempfile.TemporaryDirectory() as out:
            target = Path(out) / "fix.sql"
            code, stdout, _ = run_cli("fix", tmp, "--output", str(target))
            self.assertEqual(code, 0, stdout)
            self.assertIn("resolved", stdout)
            self.assertIn("enable row level security", target.read_text().lower())


if __name__ == "__main__":
    unittest.main()
