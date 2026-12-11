from __future__ import annotations

import io
import json
import subprocess
import sys
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path

from tests.helpers import FIXTURES, ROOT
from vibeshield.cli import main


class CliTest(unittest.TestCase):
    def run_cli(self, *args: str) -> tuple[int, str]:
        buf = io.StringIO()
        with redirect_stdout(buf):
            code = main(list(args))
        return code, buf.getvalue()

    def test_markdown_report_sections(self) -> None:
        code, out = self.run_cli("audit", str(FIXTURES / "s10-rls-backed-route"))
        self.assertEqual(code, 0)
        for heading in (
            "## Verified vulnerabilities",
            "## Potential vulnerabilities",
            "## Security improvements",
            "## Checks that were not possible",
            "## Areas not covered by this audit",
        ):
            self.assertIn(heading, out)
        self.assertIn("No findings does not mean the application is secure", out)

    def test_json_report_and_fail_on(self) -> None:
        code, out = self.run_cli(
            "audit", str(FIXTURES / "v05-service-role-in-client"), "--format", "json", "--fail-on", "high"
        )
        self.assertEqual(code, 2)
        data = json.loads(out)
        finding = data["findings"][0]
        for key in (
            "id",
            "rule_id",
            "title",
            "severity",
            "confidence",
            "classification",
            "locations",
            "evidence",
            "root_cause",
            "attack_scenario",
            "preconditions",
            "impact",
            "remediation",
            "verification",
            "references",
        ):
            self.assertIn(key, finding)

    def test_output_directory(self) -> None:
        with tempfile.TemporaryDirectory() as out:
            code, _ = self.run_cli("audit", str(FIXTURES / "v01-missing-rls"), "--format", "both", "--output", out)
            self.assertEqual(code, 0)
            self.assertTrue((Path(out) / "vibeshield-report.md").exists())
            self.assertTrue((Path(out) / "vibeshield-report.json").exists())

    def test_inventory(self) -> None:
        code, out = self.run_cli("inventory", str(FIXTURES / "v03-idor-cross-file"))
        self.assertEqual(code, 0)
        data = json.loads(out)
        entry = data["entry_points"][0]
        self.assertTrue(entry["uses_service_role"])
        self.assertEqual(entry["tables"], ["bookings"])
        self.assertEqual(len(entry["path"]), 2)

    def test_skill_entry_script(self) -> None:
        proc = subprocess.run(
            [sys.executable, "-I", str(ROOT / "scripts" / "vibeshield.py"), "--version"],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(proc.returncode, 0)
        self.assertIn("vibeshield 0.1.0", proc.stdout)


class EvalTest(unittest.TestCase):
    def test_committed_results_are_current(self) -> None:
        proc = subprocess.run(
            [sys.executable, "-I", str(ROOT / "evals" / "run_eval.py"), "--check"],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(proc.returncode, 0, proc.stdout[-2000:])

    def test_every_fixture_has_expectations(self) -> None:
        fixtures = {p.name for p in FIXTURES.iterdir() if p.is_dir()}
        expected = {p.stem for p in (ROOT / "evals" / "expected-results").glob("*.json")}
        self.assertEqual(fixtures, expected)
        core = [json.loads(p.read_text()) for p in (ROOT / "evals" / "expected-results").glob("*.json")]
        core = [c for c in core if c.get("suite", "core") == "core"]
        self.assertEqual(sum(1 for c in core if c["vulnerable"]), 15)
        self.assertEqual(sum(1 for c in core if not c["vulnerable"]), 15)


if __name__ == "__main__":
    unittest.main()
