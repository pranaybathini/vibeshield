from __future__ import annotations

import json
import os
import stat
import tempfile
import unittest
from pathlib import Path
from unittest import mock

import tests.helpers  # noqa: F401  (adds scripts/ to sys.path)
from vibeshield.model import Finding, Location
from vibeshield.scanners import SCANNERS, deduplicate, parse_osv, parse_trivy, run_scanner

TRIVY = {
    "Results": [
        {
            "Target": "package-lock.json",
            "Vulnerabilities": [
                {
                    "VulnerabilityID": "CVE-2025-0001",
                    "PkgName": "next",
                    "InstalledVersion": "15.0.0",
                    "FixedVersion": "15.0.1",
                    "Severity": "HIGH",
                    "Title": "Example",
                }
            ],
        }
    ]
}
OSV = {
    "results": [
        {
            "source": {"path": "package-lock.json"},
            "packages": [
                {
                    "package": {"name": "next", "version": "15.0.0"},
                    "vulnerabilities": [{"id": "GHSA-xxxx", "aliases": ["CVE-2025-0001"], "summary": "Example"}],
                }
            ],
        }
    ]
}


class ScannerTest(unittest.TestCase):
    def test_parsers_produce_unverified_findings(self) -> None:
        trivy = parse_trivy(TRIVY)
        self.assertEqual(len(trivy), 1)
        self.assertEqual(trivy[0].classification, "Unverified")
        self.assertEqual(trivy[0].severity, "high")
        self.assertEqual(len(parse_osv(OSV)), 1)

    def test_dependency_alias_deduplication(self) -> None:
        merged = deduplicate([], parse_trivy(TRIVY) + parse_osv(OSV))
        self.assertEqual(len(merged), 1)
        self.assertEqual(merged[0].also_reported_by, ["osv-scanner"])
        self.assertFalse(any(e.startswith("ids:") for e in merged[0].evidence))

    def test_secret_merges_with_native_finding(self) -> None:
        native = Finding(
            "VS-KEY-001",
            "t",
            "secrets",
            "critical",
            "high",
            "Confirmed",
            [Location("a.ts", 3)],
            [],
            "",
            "",
            [],
            "",
            "",
            "",
        )
        external = SCANNERS["gitleaks"].parse([{"RuleID": "jwt", "File": "a.ts", "StartLine": 3}])
        merged = deduplicate([native], external)
        self.assertEqual(len(merged), 1)
        self.assertEqual(merged[0].also_reported_by, ["gitleaks"])

    def test_missing_scanner_degrades_gracefully(self) -> None:
        with mock.patch("shutil.which", return_value=None):
            findings, error = run_scanner(SCANNERS["semgrep"], Path("."))
        self.assertEqual(findings, [])
        assert error is not None
        self.assertIn("not installed", error)

    @unittest.skipIf(os.name == "nt", "uses a POSIX shell script as a fake scanner")
    def test_runs_installed_scanner_and_parses_json(self) -> None:
        with tempfile.TemporaryDirectory() as bindir, tempfile.TemporaryDirectory() as target:
            fake = Path(bindir) / "osv-scanner"
            fake.write_text("#!/bin/sh\nprintf '%s\\n' '" + json.dumps(OSV) + "'\nexit 1\n")
            fake.chmod(fake.stat().st_mode | stat.S_IEXEC)
            with mock.patch.dict(os.environ, {"PATH": bindir}):
                findings, error = run_scanner(SCANNERS["osv-scanner"], Path(target))
        self.assertIsNone(error)
        self.assertEqual([f.rule_id for f in findings], ["OSV-SCANNER:GHSA-xxxx"])


if __name__ == "__main__":
    unittest.main()
