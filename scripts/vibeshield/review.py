"""Fingerprints, baselines and second-opinion verdicts.

A fingerprint identifies a finding across commits: the rule, the file and the
text of the primary line, so moving code up or down a file keeps it stable.

A baseline is a list of fingerprints that were already known. Findings in it
are reported as "unchanged" and do not fail ``--fail-on``, so CI only blocks
on what a change introduces.

Verdicts come from the second-opinion pass (see references/verification.md).
Each one names a fingerprint, says confirmed / needs_validation / rejected,
and carries a reason and a trace of file:line references. The trace is checked
against the files on disk, so a verdict cannot cite code that does not exist.
"""

from __future__ import annotations

import hashlib
import json
import re
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from vibeshield.model import VERDICTS, Finding

_TRACE_REF_RE = re.compile(r"^\s*([^\s:]+(?:\s[^\s:]+)*?):(\d+)\b")


def _normalise(line: str) -> str:
    return re.sub(r"\s+", " ", line).strip()


def fingerprint_findings(root: Path, findings: list[Finding]) -> None:
    cache: dict[str, list[str]] = {}

    def line_text(rel: str, line: int) -> str:
        if rel not in cache:
            try:
                cache[rel] = (root / rel).read_text(encoding="utf-8", errors="replace").splitlines()
            except OSError:
                cache[rel] = []
        lines = cache[rel]
        return lines[line - 1] if 0 < line <= len(lines) else ""

    seen: dict[str, int] = {}
    for f in findings:
        loc = f.primary
        material = "|".join((f.rule_id, loc.file, _normalise(line_text(loc.file, loc.line)), loc.note))
        digest = hashlib.sha256(material.encode("utf-8")).hexdigest()[:20]
        count = seen.get(digest, 0)
        seen[digest] = count + 1
        f.fingerprint = digest if count == 0 else f"{digest}:{count + 1}"


# -- baselines ------------------------------------------------------------------


def baseline_document(findings: list[Finding]) -> str:
    entries = [
        {"fingerprint": f.fingerprint, "rule": f.rule_id, "file": f.primary.file, "title": f.title}
        for f in findings
        if f.kind == "vulnerability"
    ]
    return json.dumps({"tool": "vibeshield", "baseline_version": 1, "findings": entries}, indent=2) + "\n"


def load_baseline(path: Path) -> set[str]:
    """Fingerprints from a baseline file or from an earlier JSON report."""
    data = _read_json(path, "baseline")
    items = data.get("findings")
    if not isinstance(items, list):
        raise ValueError(f"{path}: expected a 'findings' list")
    # An earlier JSON report also lists findings a verdict rejected; they count as known.
    extra = data.get("rejected")
    if isinstance(extra, list):
        items = items + extra
    return {str(item["fingerprint"]) for item in items if isinstance(item, dict) and item.get("fingerprint")}


def apply_baseline(findings: list[Finding], known: set[str]) -> None:
    for f in findings:
        f.baseline_state = "unchanged" if f.fingerprint in known else "new"


# -- verdicts -------------------------------------------------------------------


@dataclass
class Verdict:
    fingerprint: str
    verdict: str
    reason: str
    trace: list[str]


def load_verdicts(path: Path) -> list[Verdict]:
    data = _read_json(path, "verdicts")
    items = data.get("verdicts")
    if not isinstance(items, list):
        raise ValueError(f"{path}: expected a 'verdicts' list")
    verdicts: list[Verdict] = []
    for index, item in enumerate(items):
        where = f"{path}: verdicts[{index}]"
        if not isinstance(item, dict):
            raise ValueError(f"{where}: expected an object")
        fingerprint = str(item.get("fingerprint") or "")
        verdict = str(item.get("verdict") or "")
        reason = str(item.get("reason") or "").strip()
        trace = item.get("trace") or []
        if not fingerprint:
            raise ValueError(f"{where}: missing 'fingerprint'")
        if verdict not in VERDICTS:
            raise ValueError(f"{where}: 'verdict' must be one of {', '.join(VERDICTS)}")
        if not reason:
            raise ValueError(f"{where}: a verdict needs a 'reason'")
        if not isinstance(trace, list) or not all(isinstance(t, str) for t in trace):
            raise ValueError(f"{where}: 'trace' must be a list of 'file:line what' strings")
        if verdict != "needs_validation" and not trace:
            raise ValueError(f"{where}: a {verdict} verdict needs a 'trace' of file:line references")
        verdicts.append(Verdict(fingerprint, verdict, reason, list(trace)))
    return verdicts


def _check_trace(root: Path, trace: list[str]) -> str | None:
    """Return a problem with the trace, or None when every reference exists."""
    for ref in trace:
        m = _TRACE_REF_RE.match(ref)
        if not m:
            return f"trace entry {ref!r} does not start with file:line"
        rel, line = m.group(1), int(m.group(2))
        target = (root / rel).resolve()
        if root not in target.parents and target != root:
            return f"trace entry {ref!r} points outside the project"
        try:
            count = len(target.read_text(encoding="utf-8", errors="replace").splitlines())
        except OSError:
            return f"trace entry {ref!r} names a file that does not exist"
        if not 0 < line <= count:
            return f"trace entry {ref!r} is past the end of {rel} ({count} lines)"
    return None


def apply_verdicts(
    root: Path, findings: list[Finding], verdicts: list[Verdict]
) -> tuple[list[Finding], list[Finding], list[str]]:
    """Return (kept, rejected, notes)."""
    by_print = {f.fingerprint: f for f in findings}
    notes: list[str] = []
    rejected: list[Finding] = []
    for v in verdicts:
        finding = by_print.get(v.fingerprint)
        if finding is None:
            notes.append(f"Verdict for {v.fingerprint} ignored: no current finding has that fingerprint (stale).")
            continue
        problem = _check_trace(root, v.trace)
        if problem:
            notes.append(f"Verdict for {finding.id} ({finding.rule_id}) ignored: {problem}.")
            continue
        finding.verdict = v.verdict
        finding.verdict_reason = v.reason
        trace = [f"Trace: {t}" for t in v.trace]
        if v.verdict == "confirmed":
            finding.classification = "Confirmed"
            finding.evidence += [f"Second opinion confirmed: {v.reason}", *trace]
        elif v.verdict == "needs_validation":
            finding.classification = "Unverified"
            finding.evidence += [f"Second opinion could not settle it: {v.reason}", *trace]
        else:
            finding.evidence += [f"Second opinion rejected: {v.reason}", *trace]
            rejected.append(finding)
    kept = [f for f in findings if f.verdict != "rejected"]
    return kept, rejected, notes


def _read_json(path: Path, what: str) -> dict[str, Any]:
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except OSError as exc:
        raise ValueError(f"cannot read {what} file {path}: {exc.strerror}") from exc
    except ValueError as exc:
        raise ValueError(f"{path} is not valid JSON: {exc}") from exc
    if not isinstance(data, dict):
        raise ValueError(f"{path}: expected a JSON object")
    return data
