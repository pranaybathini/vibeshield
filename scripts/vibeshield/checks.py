"""The VibeShield checks. Each check turns model facts into Findings."""

from __future__ import annotations

import base64
import json
import re
from collections.abc import Iterable

from vibeshield.catalog import RULES
from vibeshield.flow import SERVICE_KEY_RE, Flow, Tracer, entry_points
from vibeshield.jsmodel import Project
from vibeshield.model import Finding, Location
from vibeshield.sqlmodel import OWNER_COLUMNS, TENANT_COLUMNS, SqlModel
from vibeshield.textutil import redact

_JWT_RE = re.compile(r"eyJ[\w-]{10,}\.eyJ[\w-]{10,}\.[\w-]{10,}")
_SECRET_KEY_RE = re.compile(r"sb_secret_[\w-]{16,}")
_ID_COLUMN_RE = re.compile(r"id|\w+_id|slug|uuid")
_PUBLIC_SERVICE_ENV_RE = re.compile(r"NEXT_PUBLIC_\w*(?:SERVICE_ROLE|SERVICE_KEY|SECRET_KEY)\w*")


def make(
    rule_id: str,
    locations: list[Location],
    evidence: list[str],
    *,
    classification: str,
    confidence: str,
    preconditions: Iterable[str] = (),
    severity: str | None = None,
    kind: str = "vulnerability",
    title: str | None = None,
) -> Finding:
    rule = RULES[rule_id]
    return Finding(
        rule_id=rule.id,
        title=title or rule.title,
        category=rule.category,
        severity=severity or rule.severity,
        confidence=confidence,
        classification=classification,
        locations=locations,
        evidence=evidence,
        root_cause=rule.root_cause,
        attack_scenario=rule.attack_scenario,
        preconditions=list(preconditions),
        impact=rule.impact,
        remediation=rule.remediation,
        verification=rule.verification,
        references=list(rule.references),
        kind=kind,
    )


# -- SQL checks -----------------------------------------------------------------


def check_rls(sql: SqlModel, client_access: dict[str, list[Location]]) -> list[Finding]:
    findings: list[Finding] = []
    for table in sql.tables.values():
        if table.schema != "public" or not table.columns:
            continue
        reach = client_access.get(table.name, [])
        if not table.rls_enabled:
            evidence = [
                f"`create table {table.qualified}` at {table.file}:{table.line}",
                "No `alter table ... enable row level security` for this table in any migration.",
            ]
            evidence += [f"Queried with a user-scoped client at {loc}" for loc in reach]
            findings.append(
                make(
                    "VS-RLS-001",
                    [Location(table.file, table.line, f"table {table.qualified}"), *reach],
                    evidence,
                    classification="Likely",
                    confidence="high",
                    preconditions=[
                        "The migrations reflect the deployed database (RLS was not enabled in the dashboard).",
                        "Supabase's default grants to anon and authenticated are in place.",
                    ],
                    title=f"Table `{table.name}` has no Row Level Security",
                )
            )
            continue
        if not table.is_owned():
            continue
        owner_cols = table.owner_columns() + table.tenant_columns()
        for policy in sql.policies_for(table.name):
            if not policy.permissive or policy.roles == ["service_role"]:
                continue
            exprs = []
            if policy.command in {"select", "update", "delete", "all"}:
                exprs.append(("using", policy.using))
            if policy.command in {"insert", "update", "all"} and policy.check is not None:
                exprs.append(("with check", policy.check))
            if policy.command == "insert" and policy.check is None:
                exprs.append(("with check", None))
            weak = [(label, expr) for label, expr in exprs if not sql.is_restrictive(expr)]
            if not weak:
                continue
            shown = ", ".join(f"{label} ({expr if expr is not None else 'missing'})" for label, expr in weak)
            findings.append(
                make(
                    "VS-RLS-002",
                    [Location(policy.file, policy.line, f"policy {policy.name}"), *reach],
                    [
                        f'Policy "{policy.name}" on {table.qualified} for {policy.command.upper()} '
                        f"to {', '.join(policy.roles)}: {shown}.",
                        f"Table {table.qualified} has ownership column(s): {', '.join(owner_cols)}.",
                    ]
                    + [f"Queried with a user-scoped client at {loc}" for loc in reach],
                    classification="Likely",
                    confidence="high",
                    preconditions=[f"Caller holds a valid session for role(s): {', '.join(policy.roles)}."],
                    title=f'Policy "{policy.name}" on `{table.name}` is not owner-scoped',
                )
            )
    return findings


def check_storage(sql: SqlModel) -> list[Finding]:
    findings: list[Finding] = []
    for policy in sql.policies_for("objects", schema="storage"):
        expr = policy.using if policy.using is not None else policy.check
        if sql.is_restrictive(policy.using) or sql.is_restrictive(policy.check):
            continue
        if expr and re.search(r"\bowner\b|\bowner_id\b", expr):
            continue
        bucket = re.search(r"bucket_id\s*=\s*'([^']+)'", expr or "")
        bucket_obj = sql.buckets.get(bucket.group(1)) if bucket else None
        if bucket_obj and bucket_obj.public and policy.command == "select":
            continue
        findings.append(
            make(
                "VS-STORAGE-001",
                [Location(policy.file, policy.line, f"policy {policy.name}")],
                [
                    f'Policy "{policy.name}" on storage.objects for {policy.command.upper()} '
                    f"to {', '.join(policy.roles)}: expression ({expr}) has no owner or folder check.",
                ]
                + ([f"Bucket `{bucket_obj.id}` is private (public = false)."] if bucket_obj else []),
                classification="Likely",
                confidence="high",
                preconditions=[f"Caller holds a session for role(s): {', '.join(policy.roles)}."],
            )
        )
    return findings


def check_rpc(sql: SqlModel) -> list[Finding]:
    findings: list[Finding] = []
    for func in sql.functions.values():
        if func.schema != "public" or not func.security_definer or func.returns == "trigger":
            continue
        if re.search(r"auth\.(uid|jwt|role)\s*\(|current_setting\(\s*'request\.jwt", func.body, re.I):
            continue
        if {"anon", "authenticated"} <= func.revoked_from or (
            {"public", "anon", "authenticated"} & func.revoked_from == {"public", "anon", "authenticated"}
        ):
            continue
        writes = re.findall(r"\b(update|insert\s+into|delete\s+from)\s+([\w.]+)", func.body, re.I)
        evidence = [
            f"`{func.name}({' '.join(func.args.split())})` is SECURITY DEFINER at {func.file}:{func.line}.",
            "The function body never references auth.uid(), auth.jwt() or auth.role().",
            "No migration revokes EXECUTE from anon and authenticated.",
        ]
        if writes:
            evidence.append("It writes to: " + ", ".join(sorted({w[1] for w in writes})) + ".")
        findings.append(
            make(
                "VS-RPC-001",
                [Location(func.file, func.line, f"function {func.name}")],
                evidence,
                classification="Likely",
                confidence="medium" if not writes else "high",
                preconditions=["The function is in an API-exposed schema (public by default)."],
            )
        )
    return findings


# -- Key exposure ---------------------------------------------------------------


def _jwt_role(token: str) -> str | None:
    try:
        payload = token.split(".")[1]
        payload += "=" * (-len(payload) % 4)
        data = json.loads(base64.urlsafe_b64decode(payload))
    except (ValueError, IndexError):
        return None
    role = data.get("role") if isinstance(data, dict) else None
    return role if isinstance(role, str) else None


def check_keys(project: Project, env_files: dict[str, str]) -> list[Finding]:
    findings: list[Finding] = []
    seen: set[tuple[str, int]] = set()

    def add(file: str, line: int, evidence: list[str], classification: str, confidence: str) -> None:
        if (file, line) in seen:
            return
        seen.add((file, line))
        findings.append(
            make(
                "VS-KEY-001",
                [Location(file, line)],
                evidence,
                classification=classification,
                confidence=confidence,
                preconditions=["The variable or literal holds a real service-role key in deployment."],
            )
        )

    texts = {rel: (sf.raw, sf) for rel, sf in project.files.items()}
    for rel, content in env_files.items():
        for i, text_line in enumerate(content.splitlines(), start=1):
            m = _PUBLIC_SERVICE_ENV_RE.search(text_line)
            if m:
                add(
                    rel,
                    i,
                    [f"Environment variable `{m.group(0)}` is declared with the NEXT_PUBLIC_ prefix."],
                    "Confirmed",
                    "high",
                )
    for rel, (raw, sf) in texts.items():
        for i, text_line in enumerate(raw.splitlines(), start=1):
            m = _PUBLIC_SERVICE_ENV_RE.search(text_line)
            if m:
                add(
                    rel,
                    i,
                    [
                        f"`{m.group(0)}` is referenced here; Next.js inlines NEXT_PUBLIC_ variables "
                        "into the client JavaScript bundle.",
                    ]
                    + (["This file is a client component ('use client')."] if sf.is_client else []),
                    "Confirmed",
                    "high",
                )
                continue
            for token in _JWT_RE.findall(text_line):
                if _jwt_role(token) == "service_role":
                    add(rel, i, [f"Hardcoded JWT with role `service_role`: `{redact(token)}`."], "Confirmed", "high")
            for token in _SECRET_KEY_RE.findall(text_line):
                add(rel, i, [f"Hardcoded Supabase secret key: `{redact(token)}`."], "Confirmed", "high")
            if sf.is_client and SERVICE_KEY_RE.search(text_line) and "process.env" in text_line:
                add(
                    rel,
                    i,
                    ["A client component reads a service-role variable from process.env."],
                    "Likely",
                    "medium",
                )
    return findings


def check_client_imports_admin(project: Project, tracer: Tracer) -> list[Finding]:
    findings: list[Finding] = []
    for sf in project.files.values():
        if not sf.is_client:
            continue
        for local, (module, imported) in sf.imports.items():
            target = project.resolve_module(sf, module)
            if target is None:
                continue
            fn = target.exported(imported)
            is_admin = (fn is not None and tracer.is_admin_factory(fn)) or imported in tracer.module_admin_consts(
                target
            )
            if not is_admin:
                continue
            line = next(
                (i for i, t in enumerate(sf.raw.splitlines(), start=1) if re.search(rf"\b{local}\b", t)),
                1,
            )
            findings.append(
                make(
                    "VS-KEY-001",
                    [Location(sf.rel, line), Location(target.rel, 1, "service-role client module")],
                    [
                        f"Client component {sf.rel} imports `{imported}` from {target.rel}, "
                        "which builds a service-role Supabase client.",
                    ],
                    classification="Likely",
                    confidence="medium",
                    preconditions=["The imported module's key variable is available to the client bundle."],
                    title="Service-role client is imported into a client component",
                )
            )
    return findings


def check_server_only(project: Project, tracer: Tracer) -> list[Finding]:
    findings: list[Finding] = []
    for sf in project.files.values():
        if sf.is_client or sf.server_only or sf.kind in {"route", "action", "pages-api", "middleware"}:
            continue
        admin_fns = [fn for fn in sf.functions if fn.exported and tracer.is_admin_factory(fn)]
        if admin_fns or tracer.module_admin_consts(sf):
            line = admin_fns[0].line if admin_fns else 1
            findings.append(
                make(
                    "VS-HARDEN-001",
                    [Location(sf.rel, line)],
                    [f"{sf.rel} creates a service-role client and has no `import 'server-only'`."],
                    classification="Confirmed",
                    confidence="high",
                    kind="improvement",
                )
            )
    return findings


# -- Server flows ---------------------------------------------------------------


def _client_side_role_gate(project: Project, name: str) -> list[Location]:
    hits = []
    for sf in project.files.values():
        if not sf.is_client or not re.search(rf"\b{re.escape(name)}\b", sf.text):
            continue
        for i, text_line in enumerate(sf.raw.splitlines(), start=1):
            if re.search(r"role\s*===?\s*['\"]admin|isAdmin|is_admin", text_line):
                hits.append(Location(sf.rel, i, "client-side role check"))
                break
    return hits


def _trail(flow: Flow) -> list[str]:
    return [f"{file}:{line} `{name}()`" for file, line, name in flow.trail]


def check_flows(project: Project, sql: SqlModel, tracer: Tracer) -> tuple[list[Finding], list[Flow]]:
    findings: list[Finding] = []
    flows: list[Flow] = []
    for entry, tainted in entry_points(project):
        flow = tracer.trace(entry, tainted)
        flows.append(flow)
        entry_loc = Location(entry.file, entry.line, f"entry point {entry.name}")
        admin_queries = [q for q in flow.queries if q.admin]
        if not admin_queries:
            continue
        path = " → ".join(_trail(flow))

        if not flow.authenticated:
            if flow.signature_checks:
                continue
            risky = [
                q
                for q in admin_queries
                if q.mutation or q.tainted_filters or (sql.table(q.table) and sql.table(q.table).is_owned())  # type: ignore[union-attr]
            ]
            if not risky:
                continue
            gates = _client_side_role_gate(project, entry.name)
            q = risky[0]
            evidence = [
                f"Call path: {path}.",
                f"{q.file}:{q.line} {'writes to' if q.mutation else 'reads'} `{q.table}` with a "
                f"service-role client (`{q.client}`).",
                "No getUser(), getClaims(), getSession() or equivalent auth call on the traced path.",
            ]
            evidence += [f"The UI gates this action on a role check at {g} (client-side only)." for g in gates]
            findings.append(
                make(
                    "VS-AUTH-001",
                    [entry_loc, Location(q.file, q.line, "privileged query"), *gates],
                    evidence,
                    classification="Likely",
                    confidence="high",
                    severity="critical" if q.mutation else "high",
                    preconditions=["The entry point is deployed and reachable over HTTP."],
                    title=(
                        "Authorization is enforced only in the UI; the server action is unauthenticated"
                        if gates
                        else None
                    ),
                )
            )
            continue

        reported: set[str] = set()
        for q in admin_queries:
            if q.identity_filters or not q.tainted_filters:
                continue
            for column, expr in sorted(q.tainted_filters, key=_filter_priority):
                if _filter_priority((column, expr)) == 2 and not _ID_COLUMN_RE.fullmatch(column):
                    continue
                if column in _OWNER_FILTER_COLUMNS:
                    if flow.input_checks or flow.ownership_checks:
                        continue
                    rule = "VS-AUTHZ-002"
                elif column in TENANT_COLUMNS:
                    if flow.membership_checks or flow.role_checks:
                        continue
                    rule = "VS-AUTHZ-003"
                else:
                    if flow.ownership_checks or flow.role_checks or flow.membership_checks:
                        continue
                    rule = "VS-AUTHZ-001"
                if rule in reported:
                    continue
                reported.add(rule)
                auth_where = (flow.verified_auth or flow.session_auth)[0]
                findings.append(
                    make(
                        rule,
                        [entry_loc, Location(q.file, q.line, "query")],
                        [
                            f"Call path: {path}.",
                            f"{q.file}:{q.line} queries `{q.table}` with a service-role client "
                            f"(`{q.client}`), filtered by `{column}` = `{expr}`, a value from the request.",
                            f"The caller is authenticated ({auth_where[0]}:{auth_where[1]}), but no "
                            "comparison between the record and the caller was found on the path.",
                        ],
                        classification="Likely",
                        confidence="high" if q.file != entry.file else "medium",
                        preconditions=[
                            "The attacker has any valid account.",
                            f"The attacker knows or can guess a target `{column}` value.",
                        ],
                    )
                )
                break
    return findings, flows


_OWNER_FILTER_COLUMNS = OWNER_COLUMNS


def _filter_priority(item: tuple[str, str]) -> int:
    return 0 if item[0] in _OWNER_FILTER_COLUMNS else 1 if item[0] in TENANT_COLUMNS else 2


def check_get_session(project: Project) -> list[Finding]:
    findings: list[Finding] = []
    for sf in project.files.values():
        if sf.is_client:
            continue
        if not re.search(r"\.auth\.getSession\s*\(", sf.text):
            continue
        if re.search(r"\.auth\.(getUser|getClaims)\s*\(", sf.text):
            continue
        m = re.search(r"\.auth\.getSession\s*\(", sf.text)
        assert m is not None
        line = sf.lines.line_of(m.start())
        findings.append(
            make(
                "VS-AUTH-002",
                [Location(sf.rel, line)],
                [
                    f"{sf.rel}:{line} calls `auth.getSession()` in server-side code "
                    f"({sf.kind}) and never calls getUser() or getClaims().",
                ],
                classification="Likely",
                confidence="medium",
                preconditions=["The session object is used to allow or deny access."],
            )
        )
    return findings


def client_table_access(project: Project, tracer: Tracer) -> dict[str, list[Location]]:
    """Places where a table is queried with a user-scoped (RLS-enforced) client."""
    access: dict[str, list[Location]] = {}
    for sf in project.files.values():
        admin = tracer.admin_names_in_scope(sf)
        for fn in sf.functions:
            for m in re.finditer(r"\b(\w+)\s*\.from\(\s*['\"](\w+)['\"]\s*\)", fn.body):
                if m.group(1) in admin or m.group(1) == "storage":
                    continue
                assigned = re.search(rf"\b{m.group(1)}\s*=\s*(?:await\s+)?(\w+)\s*\(", fn.body)
                if assigned:
                    target = project.resolve_function(sf, assigned.group(1))
                    if target and tracer.is_admin_factory(target):
                        continue
                loc = Location(sf.rel, sf.lines.line_of(fn.body_offset + m.start()))
                access.setdefault(m.group(2), []).append(loc)
    return access
