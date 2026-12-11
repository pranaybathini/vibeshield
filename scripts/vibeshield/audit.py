"""Audit orchestration: discovery, model building, checks and scanners."""

from __future__ import annotations

import contextlib
import json
import os
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from vibeshield import authrules, checks, sqlrules, webrules
from vibeshield.flow import Flow, Tracer
from vibeshield.jsmodel import JS_EXTENSIONS, Project, load_project
from vibeshield.model import Coverage, Finding, assign_ids
from vibeshield.review import fingerprint_findings
from vibeshield.scanners import SCANNERS, deduplicate, run_scanner
from vibeshield.sqlmodel import SqlModel, load_sql

SKIP_DIRS = {
    "node_modules",
    ".next",
    ".git",
    "dist",
    "build",
    "out",
    ".vercel",
    ".turbo",
    "coverage",
    ".vibeshield",
    "vendor",
}
MAX_FILE_BYTES = 512 * 1024


@dataclass
class Inventory:
    root: Path
    js_files: list[Path] = field(default_factory=list)
    sql_files: list[Path] = field(default_factory=list)
    env_files: dict[str, str] = field(default_factory=dict)
    package: dict[str, Any] = field(default_factory=dict)
    skipped_large: list[str] = field(default_factory=list)

    @property
    def frameworks(self) -> list[str]:
        deps: dict[str, Any] = {}
        for key in ("dependencies", "devDependencies"):
            deps.update(self.package.get(key, {}) or {})
        found = []
        if "next" in deps:
            found.append(f"next {deps['next']}")
        for name in ("@supabase/supabase-js", "@supabase/ssr", "@supabase/auth-helpers-nextjs"):
            if name in deps:
                found.append(f"{name} {deps[name]}")
        if self.sql_files:
            found.append("SQL migrations")
        return found


def discover(root: Path) -> Inventory:
    inv = Inventory(root=root)
    pkg = root / "package.json"
    if pkg.is_file():
        try:
            inv.package = json.loads(pkg.read_text(encoding="utf-8"))
        except (ValueError, OSError):
            inv.package = {}
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = sorted(d for d in dirnames if d not in SKIP_DIRS and not d.startswith(".git"))
        for name in sorted(filenames):
            path = Path(dirpath) / name
            if path.is_symlink():
                continue
            rel = path.relative_to(root).as_posix()
            if name.startswith(".env"):
                with contextlib.suppress(OSError):
                    inv.env_files[rel] = path.read_text(encoding="utf-8", errors="replace")
                continue
            if path.suffix not in JS_EXTENSIONS and path.suffix != ".sql":
                continue
            if path.stat().st_size > MAX_FILE_BYTES:
                inv.skipped_large.append(rel)
                continue
            if path.suffix == ".sql":
                inv.sql_files.append(path)
            elif not name.endswith(".d.ts"):
                inv.js_files.append(path)
    return inv


@dataclass
class AuditResult:
    root: Path
    findings: list[Finding]
    coverage: Coverage
    inventory: Inventory
    sql: SqlModel
    project: Project
    flows: list[Flow]
    # Findings a second-opinion verdict rejected; kept for the report, never counted.
    rejected: list[Finding] = field(default_factory=list)


def run_audit(root: Path, scanners: list[str] | None = None) -> AuditResult:
    """Audit ``root``. ``scanners`` is a list of names, or None for none."""
    root = root.resolve()
    inv = discover(root)
    project = load_project(root, inv.js_files)
    sql = load_sql(root, inv.sql_files)
    owned = {t.name for t in sql.tables.values() if t.is_owned()}
    tracer = Tracer(project, owned)

    coverage = Coverage(files_scanned=len(inv.js_files), sql_files=len(inv.sql_files), tables=len(sql.tables))
    if not inv.sql_files:
        coverage.not_possible.append(
            "No SQL migrations found (expected supabase/migrations/*.sql): RLS, storage and RPC "
            "checks could not run. Export the schema with `supabase db dump` and re-run."
        )
    if not inv.js_files:
        coverage.not_possible.append("No JavaScript or TypeScript sources found: code-path checks could not run.")
    for rel in inv.skipped_large:
        coverage.not_possible.append(f"Skipped {rel}: larger than {MAX_FILE_BYTES // 1024} KB.")

    access = checks.client_table_access(project, tracer)
    findings: list[Finding] = []
    findings += checks.check_rls(sql, access)
    findings += checks.check_storage(sql)
    findings += checks.check_privileged_columns(sql)
    findings += checks.check_rpc(sql)
    findings += checks.check_keys(project, inv.env_files)
    findings += checks.check_client_imports_admin(project, tracer)
    flow_findings, flows = checks.check_flows(project, sql, tracer)
    findings += flow_findings
    findings += checks.check_get_session(project)
    findings += checks.check_server_only(project, tracer)
    findings += checks.check_payment_webhooks(project, flows)
    findings += checks.check_client_amounts(project, flows)
    findings += checks.check_third_party_keys(project, inv.env_files)
    findings += checks.check_rate_limits(project, flows)
    findings += webrules.check_web(project, flows)
    findings += authrules.check_auth_extras(project, flows)
    findings += sqlrules.check_policy_history(sql)
    coverage.entry_points = len(flows)

    external: list[Finding] = []
    for name in scanners or []:
        scanner = SCANNERS[name]
        results, error = run_scanner(scanner, root)
        if error:
            coverage.not_possible.append(error)
        else:
            coverage.scanners_run.append(name)
            external += results
    if not scanners:
        coverage.notes.append("External scanners were not run (--scanners none).")

    merged = assign_ids(deduplicate(findings, external))
    fingerprint_findings(root, merged)
    return AuditResult(root, merged, coverage, inv, sql, project, flows)


def inventory_dict(result: AuditResult) -> dict[str, Any]:
    """A compact map of the application for the agent to orient itself."""
    project, sql = result.project, result.sql
    return {
        "root": str(result.root),
        "frameworks": result.inventory.frameworks,
        "entry_points": [
            {
                "file": f.entry.file,
                "line": f.entry.line,
                "name": f.entry.name,
                "kind": project.files[f.entry.file].kind,
                "authenticated": f.authenticated,
                "uses_service_role": any(q.admin for q in f.queries),
                "path": [f"{file}:{line} {name}" for file, line, name in f.trail],
                "tables": sorted({q.table for q in f.queries}),
            }
            for f in result.flows
        ],
        "client_components": sorted(sf.rel for sf in project.files.values() if sf.is_client),
        "middleware": sorted(sf.rel for sf in project.files.values() if sf.kind == "middleware"),
        "tables": [
            {
                "table": t.qualified,
                "rls_enabled": t.rls_enabled,
                "owner_columns": t.owner_columns() + t.tenant_columns(),
                "policies": [
                    {"name": p.name, "command": p.command, "roles": p.roles, "using": p.using, "check": p.check}
                    for p in sql.policies_for(t.name, t.schema)
                ],
                "defined_at": f"{t.file}:{t.line}",
            }
            for t in sql.tables.values()
        ],
        "functions": [
            {
                "name": f.name,
                "security_definer": f.security_definer,
                "returns": f.returns,
                "revoked_from": sorted(f.revoked_from),
                "defined_at": f"{f.file}:{f.line}",
            }
            for f in sql.functions.values()
        ],
        "storage_buckets": [{"id": b.id, "public": b.public} for b in sql.buckets.values()],
        "storage_policies": [
            {"name": p.name, "command": p.command, "using": p.using, "check": p.check}
            for p in sql.policies_for("objects", "storage")
        ],
        "env_files": sorted(result.inventory.env_files),
        "not_possible": result.coverage.not_possible,
    }
