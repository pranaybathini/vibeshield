"""Optional adapters for established scanners.

Each adapter only runs a tool that is already installed. VibeShield never
installs tools, never uploads source code, and never executes project code.
Scanner output is reported as Unverified until the agent validates it.
"""

from __future__ import annotations

import json
import shutil
import subprocess
import tempfile
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from vibeshield.model import Finding, Location

_SEVERITY_MAP = {
    "CRITICAL": "critical",
    "HIGH": "high",
    "ERROR": "high",
    "MEDIUM": "medium",
    "MODERATE": "medium",
    "WARNING": "medium",
    "LOW": "low",
    "INFO": "info",
    "UNKNOWN": "medium",
}


def _sev(value: Any) -> str:
    return _SEVERITY_MAP.get(str(value or "UNKNOWN").upper(), "medium")


def _finding(
    tool: str,
    rule: str,
    title: str,
    file: str,
    line: int,
    severity: str,
    category: str,
    evidence: str,
    remediation: str,
) -> Finding:
    return Finding(
        rule_id=f"{tool.upper()}:{rule}",
        title=title,
        category=category,
        severity=severity,
        confidence="medium",
        classification="Unverified",
        locations=[Location(file, max(line, 1))],
        evidence=[evidence],
        root_cause=f"Reported by {tool}; not yet validated by tracing.",
        attack_scenario="Depends on reachability; validate before relying on it.",
        preconditions=["The reported code or dependency is used in production."],
        impact="See the scanner's description.",
        remediation=remediation,
        verification="Re-run the scanner after the fix and confirm the result is gone.",
        source=tool,
    )


def parse_gitleaks(data: Any) -> list[Finding]:
    out = []
    for item in data or []:
        out.append(
            _finding(
                "gitleaks",
                str(item.get("RuleID", "secret")),
                f"Possible secret: {item.get('Description', item.get('RuleID', 'secret'))}",
                str(item.get("File", "?")),
                int(item.get("StartLine", 1) or 1),
                "high",
                "secrets",
                f"gitleaks rule `{item.get('RuleID')}` matched (value redacted).",
                "Remove the secret from the code and its history, and rotate it.",
            )
        )
    return out


def parse_semgrep(data: Any) -> list[Finding]:
    out = []
    for item in (data or {}).get("results", []):
        extra = item.get("extra", {})
        out.append(
            _finding(
                "semgrep",
                str(item.get("check_id", "rule")).rsplit(".", 1)[-1],
                str(extra.get("message", item.get("check_id", "Semgrep finding")))[:160],
                str(item.get("path", "?")),
                int(item.get("start", {}).get("line", 1) or 1),
                _sev(extra.get("severity")),
                "sast",
                f"Semgrep rule `{item.get('check_id')}`.",
                "Follow the rule's guidance in the Semgrep registry.",
            )
        )
    return out


def parse_trivy(data: Any) -> list[Finding]:
    out = []
    for result in (data or {}).get("Results", []) or []:
        target = str(result.get("Target", "?"))
        for vuln in result.get("Vulnerabilities", []) or []:
            fixed = vuln.get("FixedVersion") or "no fixed version yet"
            finding = _finding(
                "trivy",
                str(vuln.get("VulnerabilityID")),
                f"{vuln.get('PkgName')} {vuln.get('InstalledVersion')}: {vuln.get('Title') or vuln.get('VulnerabilityID')}",
                target,
                1,
                _sev(vuln.get("Severity")),
                "dependency",
                f"{vuln.get('VulnerabilityID')} in {vuln.get('PkgName')} {vuln.get('InstalledVersion')}.",
                f"Upgrade {vuln.get('PkgName')} to {fixed}.",
            )
            finding.also_reported_by = []
            out.append(finding)
        for secret in result.get("Secrets", []) or []:
            out.append(
                _finding(
                    "trivy",
                    str(secret.get("RuleID", "secret")),
                    f"Possible secret: {secret.get('Title', 'secret')}",
                    target,
                    int(secret.get("StartLine", 1) or 1),
                    _sev(secret.get("Severity")),
                    "secrets",
                    f"Trivy secret rule `{secret.get('RuleID')}` matched (value redacted).",
                    "Remove the secret and rotate it.",
                )
            )
        for mis in result.get("Misconfigurations", []) or []:
            out.append(
                _finding(
                    "trivy",
                    str(mis.get("ID", "misconfig")),
                    str(mis.get("Title", "Misconfiguration")),
                    target,
                    int((mis.get("CauseMetadata") or {}).get("StartLine", 1) or 1),
                    _sev(mis.get("Severity")),
                    "misconfiguration",
                    str(mis.get("Message", ""))[:200],
                    str(mis.get("Resolution", "See the Trivy rule.")),
                )
            )
    return out


def parse_osv(data: Any) -> list[Finding]:
    out = []
    for result in (data or {}).get("results", []) or []:
        source = str((result.get("source") or {}).get("path", "?"))
        for pkg in result.get("packages", []) or []:
            info = pkg.get("package", {})
            for vuln in pkg.get("vulnerabilities", []) or []:
                finding = _finding(
                    "osv-scanner",
                    str(vuln.get("id")),
                    f"{info.get('name')} {info.get('version')}: {vuln.get('summary') or vuln.get('id')}",
                    source,
                    1,
                    _sev((vuln.get("database_specific") or {}).get("severity")),
                    "dependency",
                    f"{vuln.get('id')} (aliases: {', '.join(vuln.get('aliases', []) or []) or 'none'}).",
                    f"Upgrade {info.get('name')} to a fixed version.",
                )
                aliases = [str(a) for a in vuln.get("aliases", []) or []]
                finding.evidence.append("ids:" + ",".join([str(vuln.get("id")), *aliases]))
                out.append(finding)
    return out


@dataclass(frozen=True)
class Scanner:
    name: str
    executable: str
    install_hint: str
    command: Callable[[str, Path, Path], list[str]]
    parse: Callable[[Any], list[Finding]]
    output_on_stdout: bool = False

    def available(self) -> bool:
        return shutil.which(self.executable) is not None


SCANNERS: dict[str, Scanner] = {
    s.name: s
    for s in (
        Scanner(
            "semgrep",
            "semgrep",
            "pipx install semgrep  (https://semgrep.dev/docs/getting-started/)",
            lambda exe, target, out: [
                exe,
                "scan",
                "--config",
                "p/typescript",
                "--config",
                "p/javascript",
                "--json",
                "--metrics=off",
                "--quiet",
                "--output",
                str(out),
                str(target),
            ],
            parse_semgrep,
        ),
        Scanner(
            "gitleaks",
            "gitleaks",
            "brew install gitleaks  (https://github.com/gitleaks/gitleaks#installing)",
            lambda exe, target, out: [
                exe,
                "dir",
                str(target),
                "--report-format",
                "json",
                "--report-path",
                str(out),
                "--redact",
                "--no-banner",
                "--exit-code",
                "0",
            ],
            parse_gitleaks,
        ),
        Scanner(
            "trivy",
            "trivy",
            "brew install trivy  (https://trivy.dev/latest/getting-started/installation/)",
            lambda exe, target, out: [
                exe,
                "fs",
                "--scanners",
                "vuln,secret,misconfig",
                "--format",
                "json",
                "--quiet",
                "--output",
                str(out),
                str(target),
            ],
            parse_trivy,
        ),
        Scanner(
            "osv-scanner",
            "osv-scanner",
            "brew install osv-scanner  (https://google.github.io/osv-scanner/installation/)",
            lambda exe, target, out: [exe, "scan", "source", "--format", "json", "--recursive", str(target)],
            parse_osv,
            output_on_stdout=True,
        ),
    )
}


def run_scanner(scanner: Scanner, target: Path, timeout: int = 600) -> tuple[list[Finding], str | None]:
    """Run one installed scanner. Returns (findings, error message or None)."""
    exe = shutil.which(scanner.executable)
    if exe is None:
        return [], f"{scanner.name} is not installed. Install with: {scanner.install_hint}"
    with tempfile.TemporaryDirectory(prefix="vibeshield-") as tmp:
        out = Path(tmp) / "report.json"
        try:
            proc = subprocess.run(
                scanner.command(exe, target, out),
                capture_output=True,
                text=True,
                timeout=timeout,
                check=False,
            )
        except (OSError, subprocess.TimeoutExpired) as exc:
            return [], f"{scanner.name} failed to run: {exc}"
        raw = proc.stdout if scanner.output_on_stdout else (out.read_text() if out.exists() else "")
        if not raw.strip():
            if proc.returncode not in (0, 1):
                return [], f"{scanner.name} exited with code {proc.returncode}: {proc.stderr.strip()[:200]}"
            return [], None
        try:
            data = json.loads(raw)
        except json.JSONDecodeError:
            return [], f"{scanner.name} produced output that is not JSON."
    findings = scanner.parse(data)
    root = str(target.resolve())
    for finding in findings:
        finding.locations = [
            Location(loc.file.removeprefix(root).lstrip("/") if loc.file.startswith(root) else loc.file, loc.line)
            for loc in finding.locations
        ]
    return findings, None


def _dependency_ids(finding: Finding) -> set[str]:
    ids = {finding.rule_id.split(":", 1)[1]}
    for line in finding.evidence:
        if line.startswith("ids:"):
            ids |= set(line[4:].split(","))
    return ids


def deduplicate(native: list[Finding], external: list[Finding]) -> list[Finding]:
    """Merge scanner results that repeat a native finding or each other."""
    merged = list(native)
    for finding in external:
        duplicate = None
        for existing in merged:
            if finding.category == "secrets" and existing.category == "secrets":
                if existing.primary.file == finding.primary.file and existing.primary.line == finding.primary.line:
                    duplicate = existing
            elif finding.category == "dependency" and existing.category == "dependency":
                if _dependency_ids(existing) & _dependency_ids(finding):
                    duplicate = existing
            elif existing.rule_id == finding.rule_id and existing.primary == finding.primary:
                duplicate = existing
            if duplicate:
                break
        if duplicate is not None:
            if finding.source not in duplicate.also_reported_by and finding.source != duplicate.source:
                duplicate.also_reported_by.append(finding.source)
        else:
            merged.append(finding)
    for finding in merged:
        finding.evidence = [e for e in finding.evidence if not e.startswith("ids:")]
    return merged
