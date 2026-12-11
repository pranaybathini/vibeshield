"""The VibeShield checks. Each check turns model facts into Findings."""

from __future__ import annotations

import base64
import json
import re
from collections.abc import Iterable

from vibeshield.catalog import RULES
from vibeshield.flow import SERVICE_KEY_RE, SOURCE_RE, Flow, Tracer, entry_points, iter_assignments, lhs_names
from vibeshield.jsmodel import FunctionDef, Project, SourceFile, param_names
from vibeshield.model import Finding, Location
from vibeshield.sqlmodel import (
    BILLING_COLUMN_RE,
    OWNER_COLUMNS,
    PRIVILEGE_COLUMN_RE,
    PUBLIC_INTENT_RE,
    STATUS_COLUMN_RE,
    TENANT_COLUMNS,
    Policy,
    SqlModel,
    Table,
    uid_columns,
)
from vibeshield.textutil import match_bracket, redact

_JWT_RE = re.compile(r"eyJ[\w-]{10,}\.eyJ[\w-]{10,}\.[\w-]{10,}")
_SECRET_KEY_RE = re.compile(r"sb_secret_[\w-]{16,}")
_ID_COLUMN_RE = re.compile(r"id|\w+_id|slug|uuid")
# Roles a Data API request can run as. Policies for other roles (service_role,
# supabase_auth_admin used by auth hooks) are not reachable from a client.
_CLIENT_ROLES = {"public", "anon", "authenticated"}
_AUTH_ONLY_RE = re.compile(
    r"^\(*\s*(?:auth\.role\(\)\s*=\s*'authenticated'(?:::text)?|auth\.uid\(\)\s+is\s+not\s+null|true)\s*\)*$",
    re.I,
)
_VISIBILITY_RE = re.compile(
    r"\b(is_public|public|published|is_published|visibility|is_visible|visible|shared|is_shared|"
    r"is_default|is_active|active|status|listed|is_listed)\b",
    re.I,
)
_IDENTITY_TABLE_RE = re.compile(r"profile|user|account|member|customer|subscriber|staff|employee", re.I)
# Supabase's own server keys only; other providers' secrets are VS-KEY-002.
_PUBLIC_SERVICE_ENV_RE = re.compile(r"NEXT_PUBLIC_\w*(?:SERVICE_ROLE|SUPABASE\w*(?:SERVICE_KEY|SECRET_KEY|SECRET))\w*")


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
            if not policy.permissive or not set(policy.roles) & _CLIENT_ROLES:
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
            if policy.command == "select":
                public = _public_read(table, policy)
                if public:
                    findings.append(public)
                    continue
            shown = ", ".join(f"{label} ({expr if expr is not None else 'missing'})" for label, expr in weak)
            evidence = [
                f'Policy "{policy.name}" on {table.qualified} for {policy.command.upper()} '
                f"to {', '.join(policy.roles)}: {shown}.",
                f"Table {table.qualified} has ownership column(s): {', '.join(owner_cols)}.",
            ] + [f"Queried with a user-scoped client at {loc}" for loc in reach]
            auth_only = policy.command == "select" and all(
                expr is not None and _AUTH_ONLY_RE.match(expr.strip()) for _, expr in weak
            )
            if auth_only:
                findings.append(
                    make(
                        "VS-RLS-002",
                        [Location(policy.file, policy.line, f"policy {policy.name}"), *reach],
                        evidence,
                        classification="Likely",
                        confidence="low",
                        severity="medium",
                        preconditions=[
                            "The rows are private to their owner. Shared data such as a chat "
                            "room or team feed is meant to be readable by every member; if so, "
                            "scope the policy to membership rather than to any signed-in user.",
                        ],
                        title=f"Every signed-in user can read all rows of `{table.name}`",
                    )
                )
                continue
            findings.append(
                make(
                    "VS-RLS-002",
                    [Location(policy.file, policy.line, f"policy {policy.name}"), *reach],
                    evidence,
                    classification="Likely",
                    confidence="high",
                    preconditions=[f"Caller holds a valid session for role(s): {', '.join(policy.roles)}."],
                    title=f'Policy "{policy.name}" on `{table.name}` is not owner-scoped',
                )
            )
    return findings


def _public_read(table: Table, policy: Policy) -> Finding | None:
    """A SELECT policy that is public on purpose: say so, and list what it exposes."""
    expr = (policy.using or "").strip()
    by_name = PUBLIC_INTENT_RE.search(policy.name) and re.fullmatch(r"\(*\s*true\s*\)*", expr, re.I)
    by_flag = expr and not re.search(r"auth\.", expr) and _VISIBILITY_RE.search(expr)
    if not (by_name or by_flag):
        return None
    columns = [c.name for c in table.columns]
    reason = (
        f'The policy name "{policy.name}" states the rows are public.'
        if by_name
        else f"The policy filters on a visibility column: ({expr})."
    )
    return make(
        "VS-RLS-004",
        [Location(policy.file, policy.line, f"policy {policy.name}")],
        [
            reason,
            f"Every column of a visible row is returned: {', '.join(columns)}.",
        ],
        classification="Confirmed",
        confidence="high",
        kind="improvement",
        title=f"`{table.name}` is publicly readable; review its columns",
    )


def _guarded_columns(sql: SqlModel, table: Table) -> set[str]:
    """Columns that a BEFORE trigger on the table inspects or resets."""
    guarded: set[str] = set()
    for trig in sql.triggers:
        if trig.table != table.name or trig.timing != "before" or not re.search(r"update|insert", trig.events):
            continue
        func = sql.functions.get(trig.function)
        if not func:
            continue
        for col in table.columns:
            if re.search(rf"\b(new|old)\.{re.escape(col.name)}\b", func.body, re.I):
                guarded.add(col.name)
    return guarded


def check_privileged_columns(sql: SqlModel) -> list[Finding]:
    findings: list[Finding] = []
    for table in sql.tables.values():
        if table.schema != "public" or not table.rls_enabled:
            continue
        identity_table = bool(_IDENTITY_TABLE_RE.search(table.name))
        sensitive = [
            c.name
            for c in table.columns
            if PRIVILEGE_COLUMN_RE.fullmatch(c.name)
            or (identity_table and (STATUS_COLUMN_RE.fullmatch(c.name) or BILLING_COLUMN_RE.fullmatch(c.name)))
        ]
        if not sensitive:
            continue
        guarded = _guarded_columns(sql, table)
        write_policies = sorted(
            sql.policies_for(table.name), key=lambda p: {"update": 0, "all": 1, "insert": 2}.get(p.command, 3)
        )
        for policy in write_policies:
            if not policy.permissive or not ({"authenticated", "public"} & set(policy.roles)):
                continue
            if policy.command not in {"update", "insert", "all"}:
                continue
            gate = policy.check if policy.check is not None else policy.using
            owner = uid_columns(policy.using if policy.command != "insert" else policy.check)
            if not owner or not gate:
                continue
            command = "insert" if policy.command == "insert" else "update"
            if table.role_can_update_all_columns("authenticated") or command == "insert":
                writable = set(sensitive)
                if command == "insert" and "insert" in table.column_grants:
                    writable &= table.column_grants["insert"]
            else:
                writable = set(sensitive) & table.column_grants.get("update", set())
            writable = {c for c in writable if c not in guarded and not re.search(rf"\b{re.escape(c)}\b", gate, re.I)}
            if not writable:
                continue
            critical = sorted(c for c in writable if PRIVILEGE_COLUMN_RE.fullmatch(c))
            cols = critical + sorted(writable - set(critical))
            users = [
                p.name
                for p in sql.policies
                if p is not policy
                and any(re.search(rf"\b{re.escape(c)}\b", (p.using or "") + (p.check or "")) for c in cols)
            ]
            users += [f.name for f in sql.functions.values() if any(re.search(rf"\b{c}\b", f.body) for c in cols)]
            evidence = [
                f'Policy "{policy.name}" lets the row owner {command} {table.qualified} '
                f"({', '.join(sorted(owner))} = auth.uid()).",
                f"Owner-writable column(s): {', '.join(cols)}. No column grant, WITH CHECK clause "
                "or BEFORE trigger stops the owner from changing them.",
            ]
            if command == "update":
                evidence.append(
                    "The role authenticated keeps table-wide UPDATE (Supabase's default, or an explicit `grant all`)."
                    if table.role_can_update_all_columns("authenticated")
                    else "Column-level UPDATE is granted on these columns."
                )
            if users:
                evidence.append("Access decisions read these columns in: " + ", ".join(sorted(set(users))) + ".")
            findings.append(
                make(
                    "VS-RLS-003",
                    [
                        Location(policy.file, policy.line, f"policy {policy.name}"),
                        Location(table.file, table.line, f"table {table.qualified}"),
                    ],
                    evidence,
                    classification="Likely",
                    confidence="high" if users or critical else "medium",
                    severity="critical" if critical else "high",
                    preconditions=["The migrations reflect the deployed grants, triggers and policies."],
                    title=f"Users can set `{cols[0]}` on their own `{table.name}` row",
                )
            )
            break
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
        if policy.command == "select" and PUBLIC_INTENT_RE.search(policy.name):
            findings.append(
                make(
                    "VS-STORAGE-001",
                    [Location(policy.file, policy.line, f"policy {policy.name}")],
                    [
                        f'Policy "{policy.name}" lets everyone read objects in '
                        f"{'bucket `' + bucket.group(1) + '`' if bucket else 'storage'}; its name says this is intended.",
                        "Anything uploaded to this bucket later (exports, invoices, private photos) is public too.",
                    ],
                    classification="Confirmed",
                    confidence="high",
                    severity="low",
                    kind="improvement",
                    title="Bucket is publicly readable by design; keep private files out of it",
                )
            )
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
        if func.schema != "public" or not func.security_definer:
            continue
        if func.returns in {"trigger", "event_trigger"} or not func.table_access:
            continue
        if re.search(r"auth\.(uid|jwt|role)\s*\(|current_setting\(\s*'request\.jwt", func.body, re.I):
            continue
        # Supabase's default privileges grant EXECUTE to anon and authenticated directly,
        # so `revoke ... from public` alone does not close the function.
        callers = {r for r in ("anon", "authenticated") if r in func.granted_to or r not in func.revoked_from}
        if not callers:
            continue
        writes = sorted(
            {w[1] for w in re.findall(r"\b(update|insert\s+into|delete\s+from)\s+([\w.]+)", func.body, re.I)}
        )
        args = " ".join(func.args.split())
        evidence = [
            f"`{func.name}({args})` is SECURITY DEFINER at {func.file}:{func.line}.",
            "The function body never references auth.uid(), auth.jwt() or auth.role().",
        ]
        granted = sorted(func.granted_to & callers)
        evidence.append(
            f"EXECUTE is granted to {', '.join(granted)}."
            if granted
            else f"No migration revokes EXECUTE from {', '.join(sorted(callers))} "
            "(Supabase grants it to both by default)."
        )
        if writes:
            evidence.append("It writes to: " + ", ".join(writes) + ".")
        if not func.search_path:
            evidence.append("It does not pin search_path.")
        targets_user = bool(re.search(r"\b(p_|_)?(user|owner|profile|account|customer)_?id\b", func.args, re.I))
        # Writes are the serious case; a read-only lookup keyed by a user id leaks that
        # user's data, and anything else is usually a harmless helper.
        severity = "high" if writes else "medium"
        findings.append(
            make(
                "VS-RPC-001",
                [Location(func.file, func.line, f"function {func.name}")],
                evidence,
                classification="Likely",
                confidence="high" if writes or granted else "medium" if targets_user else "low",
                severity=severity,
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
    if not isinstance(data, dict) or data.get("iss") == "supabase-demo":
        # The Supabase CLI's local-development keys are published in its docs and
        # only work against `supabase start`; they are not secrets.
        return None
    role = data.get("role")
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
        if sf.is_client or sf.server_only or sf.kind in {"route", "action", "pages-api", "middleware", "edge-function"}:
            continue
        if re.search(r"(^|/)supabase/functions/", sf.rel):  # Deno code never reaches a browser bundle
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
            if flow.signature_checks or _unsigned_payment_webhook(project, flow):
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
            edge = project.files[entry.file].kind == "edge-function"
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
                    severity="critical" if q.mutation and (q.tainted_filters or not edge) else "high",
                    preconditions=[
                        "The entry point is deployed and reachable over HTTP."
                        if not edge
                        else "The function is deployed. With verify_jwt on (the default) the public "
                        "anon key is enough to call it; with it off, no key is needed."
                    ],
                    title=(
                        "Authorization is enforced only in the UI; the server action is unauthenticated"
                        if gates
                        else "Edge Function uses the service role without checking the caller"
                        if edge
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


_SERVER_KINDS = {"route", "action", "pages-api", "middleware", "server-component", "edge-function"}


def _runs_on_server(sf: SourceFile, offset: int) -> bool:
    """Is the getSession() call at `offset` executed on the server?

    Files without 'use client' are not all server code: a Pages Router page, a
    zustand store or a React context is bundled for the browser, where
    getSession() is the right call."""
    if sf.kind in _SERVER_KINDS:
        return True
    if sf.server_only or re.search(r"from\s+['\"](next/headers|@supabase/ssr|[^'\"]*supabase/server)['\"]", sf.text):
        browser_only = "createBrowserClient" in sf.text and "createServerClient" not in sf.text
        return not browser_only
    for fn in sf.functions:
        if fn.name in {"getServerSideProps", "getStaticProps"} and fn.body_offset <= offset < fn.body_offset + len(
            fn.body
        ):
            return True
    return False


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
        if not _runs_on_server(sf, m.start()):
            continue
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


# -- Payments, third-party secrets and abuse --------------------------------------

_PAYMENT_HINT_RE = re.compile(
    r"stripe|lemon_?squeezy|paddle|polar|razorpay|paypal|checkout|invoice|payment|billing|subscription", re.I
)
_PAYMENT_EVENT_RE = re.compile(
    r"['\"`](?:checkout\.session\.(?:completed|async_payment_succeeded|expired)|"
    r"invoice\.(?:paid|payment_succeeded|payment_failed|finalized)|"
    r"payment_intent\.(?:succeeded|payment_failed)|charge\.(?:succeeded|refunded|dispute\.created)|"
    r"customer\.subscription\.(?:created|updated|deleted)|"
    r"order_created|subscription_(?:created|updated|cancelled|payment_success))['\"`]"
)
_EVENT_DISPATCH_RE = re.compile(r"\bevent\.type\b|\bevent_name\b|\beventType\b")
_WEBHOOK_VERIFY_RE = re.compile(
    r"constructEvent(?:Async)?\s*\(|\.verify\s*\(|timingSafeEqual|verifyWebhook\w*\s*\(|"
    r"verifySignature\s*\(|validateWebhook\w*\s*\(|validateEvent\s*\(|createHmac\s*\(|"
    r"\.unmarshal\s*\(|crypto\.subtle\.verify"
)
_SIGNATURE_HEADER_RE = re.compile(r"headers\.get\(\s*['\"][\w-]*signature", re.I)


def _flow_text(flow: Flow) -> str:
    return "\n".join(fn.body for fn in flow.functions)


def _line_text(project: Project, file: str, line: int) -> str:
    sf = project.files.get(file)
    if sf is None:
        return ""
    lines = sf.raw.splitlines()
    return lines[line - 1] if 0 < line <= len(lines) else ""


def _webhook_verified(project: Project, flow: Flow) -> bool:
    if _WEBHOOK_VERIFY_RE.search(_flow_text(flow)):
        return True
    # Shared-secret comparisons count; merely reading the signature header does not.
    for file, line in flow.signature_checks:
        text = _line_text(project, file, line)
        if not _SIGNATURE_HEADER_RE.search(text) or _WEBHOOK_VERIFY_RE.search(text):
            return True
    return False


def _is_webhook_entry(project: Project, flow: Flow) -> bool:
    entry = flow.entry
    kind = project.files[entry.file].kind
    if kind == "route":
        return entry.name == "POST"
    return kind in {"pages-api", "edge-function"}


def _unsigned_payment_webhook(project: Project, flow: Flow) -> bool:
    """A payment webhook handler that never verifies the provider's signature."""
    if flow.authenticated or not _is_webhook_entry(project, flow):
        return False
    entry_sf = project.files[flow.entry.file]
    text = _flow_text(flow)
    webhook = (
        "webhook" in entry_sf.rel.lower()
        or bool(_PAYMENT_EVENT_RE.search(text))
        or bool(_EVENT_DISPATCH_RE.search(text))
    )
    if not webhook:
        return False
    payment = bool(
        _PAYMENT_HINT_RE.search(entry_sf.rel)
        or _PAYMENT_EVENT_RE.search(text)
        or re.search(r"stripe", entry_sf.text, re.I)
    )
    return payment and not _webhook_verified(project, flow)


def check_payment_webhooks(project: Project, flows: list[Flow]) -> list[Finding]:
    findings: list[Finding] = []
    for flow in flows:
        if not _unsigned_payment_webhook(project, flow):
            continue
        entry = flow.entry
        text = _flow_text(flow)
        mutations = [q for q in flow.queries if q.mutation]
        admin_mutation = next((q for q in mutations if q.admin), None)
        events = sorted({m.group(0).strip("'\"`") for m in _PAYMENT_EVENT_RE.finditer(text)})
        sf = project.files[entry.file]
        body_source = re.search(r"\.json\s*\(\s*\)|\.text\s*\(\s*\)|req(?:uest)?\.body", entry.body)
        evidence = [
            f"{entry.file}:{entry.line} `{entry.name}` handles webhook events"
            + (f" ({', '.join(events)})" if events else "")
            + "."
        ]
        if body_source:
            line = sf.lines.line_of(entry.body_offset + body_source.start())
            evidence.append(f"{entry.file}:{line} reads the event straight from the request body.")
        evidence.append(
            "No constructEvent(), Webhook.verify(), HMAC with timingSafeEqual or shared-secret "
            "comparison on the traced path."
        )
        locations = [Location(entry.file, entry.line, f"entry point {entry.name}")]
        target = admin_mutation or (mutations[0] if mutations else None)
        if target:
            evidence.append(
                f"{target.file}:{target.line} then writes to `{target.table}`"
                + (f" with a service-role client (`{target.client}`)." if target.admin else ".")
            )
            locations.append(Location(target.file, target.line, "state change driven by the event"))
        findings.append(
            make(
                "VS-PAY-001",
                locations,
                evidence,
                classification="Likely",
                confidence="high" if target or events else "medium",
                severity="critical" if admin_mutation else "high",
                preconditions=[
                    "The endpoint is deployed and reachable over HTTP (payment providers require a public URL).",
                    "No gateway in front of the app verifies the signature before the request arrives.",
                ],
            )
        )
    return findings


_STRIPE_CHARGE_RE = re.compile(
    r"\.(checkout\.sessions|paymentIntents|prices|invoiceItems|subscriptions|subscriptionItems|"
    r"paymentLinks|charges)\.create\s*\("
)
_AMOUNT_KEY_RE = re.compile(r"(?<![\w$])(unit_amount_decimal|unit_amount|amount)\s*:\s*")
_AMOUNT_SHORTHAND_RE = re.compile(r"(?<=[{,])\s*(unit_amount|amount)\s*(?=[,}])")
_PRICE_DATA_RE = re.compile(r"(?<![\w$])price_data\s*:\s*")
_LINE_ITEMS_RE = re.compile(r"(?<![\w$])line_items\s*:\s*")
_MAP_RE = re.compile(r"([\w$.?\[\]]+?)\.map\(\s*(?:async\s*)?(?:\(\s*([^)]*?)\s*\)|([\w$]+))\s*=>")
_DB_READ_RE = re.compile(
    r"\.from\(\s*['\"]|\bprisma\.|\.findUnique\s*\(|\.findFirst\s*\(|\.findMany\s*\(|"
    r"\.(?:prices|products)\.retrieve\s*\(|\.single\s*\(\s*\)|\.maybeSingle\s*\(\s*\)|\bdb\.(?:select|query)\b"
)
_LOOKUP_RE = re.compile(r"(?<![\w$.])([A-Za-z_$][\w$]*)\s*(\[|\.(?:find|get)\s*\()")


def _value_end(text: str, start: int) -> int:
    """End of an object property value starting at `start` (stops at a top-level , or })."""
    depth = 0
    i = start
    while i < len(text):
        ch = text[i]
        if ch in "([{":
            depth += 1
        elif ch in ")]}":
            if depth == 0:
                return i
            depth -= 1
        elif ch == "," and depth == 0:
            return i
        i += 1
    return i


def _refs(expr: str, names: set[str]) -> bool:
    return any(re.search(rf"(?<![\w$.]){re.escape(n)}\b", expr) for n in names)


def _strip_lookups(expr: str, tainted: set[str]) -> str:
    """Blank out server-side table lookups (`PLANS[plan]`, `catalog.find(...)`)."""
    pos = 0
    while True:
        m = _LOOKUP_RE.search(expr, pos)
        if not m:
            return expr
        name = m.group(1)
        if name in tainted or SOURCE_RE.fullmatch(name) or name in {"await", "return"}:
            pos = m.end()
            continue
        open_idx = m.end() - 1
        close = match_bracket(expr, open_idx, expr[open_idx], "]" if expr[open_idx] == "[" else ")")
        if close == -1:
            return expr
        expr = expr[: m.start()] + "__lookup__" + expr[close + 1 :]
        pos = m.start() + len("__lookup__")


def _expr_tainted(expr: str, tainted: set[str]) -> bool:
    expr = _strip_lookups(expr, tainted)
    return bool(SOURCE_RE.search(expr)) or _refs(expr, tainted)


def _effective_taint(fn: FunctionDef, tainted: set[str]) -> set[str]:
    """Tracer taint minus values that were re-read from the database or a server-side table."""
    effective = set(tainted)
    for a in iter_assignments(fn.body):
        names = lhs_names(a.lhs)
        rhs = a.rhs
        if not set(names) & effective:
            continue
        if _DB_READ_RE.search(rhs) or not _expr_tainted(rhs, effective - set(names)):
            effective.difference_update(names)
    for m in _MAP_RE.finditer(fn.body):
        if _expr_tainted(m.group(1), effective):
            effective.update(param_names(m.group(2) or m.group(3) or ""))
    return effective


def _assignment_rhs(body: str, name: str) -> str | None:
    for a in iter_assignments(body):
        if name in lhs_names(a.lhs):
            return a.rhs
    return None


def check_client_amounts(project: Project, flows: list[Flow]) -> list[Finding]:
    findings: list[Finding] = []
    seen: set[tuple[str, int]] = set()
    for flow in flows:
        if project.files[flow.entry.file].kind in {"middleware", "server-component"}:
            continue
        for fn in flow.functions:
            sf = project.files[fn.file]
            if not re.search(r"stripe", sf.text, re.I):
                continue
            tainted = _effective_taint(fn, flow.tainted_by_function.get(fn.key, set()))
            if not tainted and not SOURCE_RE.search(fn.body):
                continue
            window_start = 0
            for call in _STRIPE_CHARGE_RE.finditer(fn.body):
                open_idx = call.end() - 1
                close = match_bracket(fn.body, open_idx)
                if close == -1:
                    close = len(fn.body)
                args = fn.body[open_idx + 1 : close]
                hits: list[tuple[int, str]] = []
                # unit_amount and price_data are Stripe-only keys: look from the previous Stripe
                # call up to the end of this one, since line items are often built before the
                # call. `amount` is a common word, so only inside the call's arguments.
                for regex, scope, scope_offset in (
                    (_AMOUNT_KEY_RE, fn.body, 0),
                    (_PRICE_DATA_RE, fn.body, 0),
                    (_LINE_ITEMS_RE, args, open_idx + 1),
                ):
                    for m in regex.finditer(scope):
                        key = m.group(1) if m.groups() else m.group(0).split(":")[0].strip()
                        if scope is fn.body:
                            low = open_idx if key == "amount" else window_start
                            if not low <= m.start() < close:
                                continue
                        expr = scope[m.end() : _value_end(scope, m.end())].strip()
                        if regex is _PRICE_DATA_RE and expr.startswith("{"):
                            continue  # an object literal: its unit_amount is checked on its own
                        if regex is _LINE_ITEMS_RE:
                            # Only line items passed through from the request as they are.
                            if not re.fullmatch(r"[\w$.?]+", expr) or not _expr_tainted(expr, tainted):
                                continue
                            rhs = _assignment_rhs(fn.body, expr.split(".")[0])
                            if rhs is not None and re.search(r"\.map\(|\[\s*\{", rhs):
                                continue
                        elif not _expr_tainted(expr, tainted):
                            continue
                        hits.append((scope_offset + m.start(), f"`{key}: {' '.join(expr.split())[:80]}`"))
                for m in _AMOUNT_SHORTHAND_RE.finditer(args):
                    if m.group(1) in tainted:
                        hits.append((open_idx + 1 + m.start(1), f"`{m.group(1)}` (shorthand property)"))
                window_start = close
                if not hits:
                    continue
                call_line = sf.lines.line_of(fn.body_offset + call.start())
                if (sf.rel, call_line) in seen:
                    continue
                seen.add((sf.rel, call_line))
                hits.sort()
                value_line = sf.lines.line_of(fn.body_offset + hits[0][0])
                entry = flow.entry
                evidence = [
                    f"Call path: {' → '.join(_trail(flow))}.",
                    f"{sf.rel}:{call_line} calls Stripe `{call.group(1)}.create()`.",
                    f"{sf.rel}:{value_line} sets the price from request-controlled data: "
                    + ", ".join(h[1] for h in hits[:3])
                    + ".",
                ]
                locations = [Location(entry.file, entry.line, f"entry point {entry.name}")]
                if (sf.rel, call_line) != (entry.file, entry.line):
                    locations.append(Location(sf.rel, call_line, "Stripe charge created"))
                if value_line != call_line:
                    locations.append(Location(sf.rel, value_line, "amount from the request"))
                findings.append(
                    make(
                        "VS-PAY-002",
                        locations,
                        evidence,
                        classification="Likely",
                        confidence="high" if any("line_items" not in h[1] for h in hits) else "medium",
                        preconditions=[
                            "The order is fulfilled from the Stripe payment result without "
                            "re-checking the amount against the catalogue.",
                        ],
                    )
                )
    return findings


_PUBLIC_ENV_RE = re.compile(r"\b(?:NEXT_PUBLIC|VITE|EXPO_PUBLIC|PUBLIC|REACT_APP)_\w+")
_PROVIDER_SECRET_RE = re.compile(
    r"_(?:OPENAI|ANTHROPIC|CLAUDE|GEMINI|GOOGLE_AI|GOOGLE_GENERATIVE_AI|GROQ|MISTRAL|COHERE|"
    r"REPLICATE|DEEPSEEK|ELEVENLABS|ELEVEN_LABS|PERPLEXITY|OPENROUTER|TOGETHER|FIREWORKS|XAI|"
    r"HUGGINGFACE|HF|STRIPE_SECRET|STRIPE_RESTRICTED|STRIPE_WEBHOOK|RESEND|SENDGRID|POSTMARK|"
    r"MAILGUN|TWILIO_AUTH|TWILIO_API_SECRET|LEMONSQUEEZY|LEMON_SQUEEZY)(?:_\w*)?_(?:KEY|TOKEN|SECRET)\b"
)
_PUBLIC_BY_DESIGN_RE = re.compile(r"PUBLISHABLE|_ANON_|SITE_KEY|CLIENT_ID")
_SECRET_LITERAL_RE = re.compile(
    r"\b(?:sk_live_[0-9A-Za-z]{16,}|rk_live_[0-9A-Za-z]{16,})|"
    r"(?<![\w-])(?:sk-ant-[\w-]{20,}|sk-proj-[\w-]{20,})"
)
_BROWSER_SDK_RE = re.compile(r"dangerouslyAllowBrowser\s*:\s*true")


def _browser_files(project: Project) -> set[str]:
    """Client components and every local module they import, transitively."""
    shipped: set[str] = set()
    stack = [sf for sf in project.files.values() if sf.is_client]
    while stack:
        sf = stack.pop()
        if sf.rel in shipped or sf.server_only:
            continue
        shipped.add(sf.rel)
        modules = {module for module, _ in sf.imports.values()} | set(sf.side_imports)
        for module in modules:
            target = project.resolve_module(sf, module)
            if target is not None and target.rel not in shipped:
                stack.append(target)
    return shipped


def _public_secret_name(name: str) -> bool:
    return bool(_PROVIDER_SECRET_RE.search(name)) and not _PUBLIC_BY_DESIGN_RE.search(name)


def check_third_party_keys(project: Project, env_files: dict[str, str]) -> list[Finding]:
    browser = _browser_files(project)
    # variable or literal -> (locations, evidence, payment key, seen in an env file or browser code)
    groups: dict[str, tuple[list[Location], list[str], bool, bool]] = {}

    def add(key: str, loc: Location, evidence: str, payment: bool, exposed: bool = True) -> None:
        locs, ev, pay, shown = groups.setdefault(key, ([], [], False, False))
        if any(existing.file == loc.file and existing.line == loc.line for existing in locs):
            return
        locs.append(loc)
        ev.append(evidence)
        groups[key] = (locs, ev, pay or payment, shown or exposed)

    for rel, content in env_files.items():
        for i, text_line in enumerate(content.splitlines(), start=1):
            decl = re.match(r"\s*(?:export\s+)?(\w+)\s*=\s*(.*)", text_line)
            if not decl or not _PUBLIC_ENV_RE.fullmatch(decl.group(1)) or not _public_secret_name(decl.group(1)):
                continue
            name, value = decl.group(1), decl.group(2).strip().strip("'\"")
            if _PUBLIC_SERVICE_ENV_RE.search(name):
                continue  # reported as VS-KEY-001
            add(
                name,
                Location(rel, i, f"{name} declared"),
                f"{rel}:{i} declares `{name}` with a public prefix, so the build inlines it into browser JavaScript.",
                "STRIPE" in name or value.startswith(("sk_live_", "rk_live_")),
            )
    for rel, sf in project.files.items():
        ships = rel in browser
        for i, text_line in enumerate(sf.raw.splitlines(), start=1):
            for m in _PUBLIC_ENV_RE.finditer(text_line):
                name = m.group(0)
                if not _public_secret_name(name) or _PUBLIC_SERVICE_ENV_RE.search(name):
                    continue
                if not re.search(rf"(?:process\.env|import\.meta\.env)\s*(?:\.\s*|\[\s*['\"]){name}\b", text_line):
                    continue
                add(
                    name,
                    Location(rel, i, "used in browser code" if ships else "referenced"),
                    f"{rel}:{i} reads `{name}`"
                    + (
                        " in code that ships to the browser."
                        if ships
                        else "; the public prefix makes it a build-time constant."
                    ),
                    "STRIPE" in name,
                    ships,
                )
            if not ships:
                continue
            for token in _SECRET_LITERAL_RE.findall(text_line):
                add(
                    f"literal:{rel}:{i}",
                    Location(rel, i, "hardcoded secret in browser code"),
                    f"{rel}:{i} hardcodes a secret key (`{redact(token)}`) in code that ships to the browser.",
                    token.startswith(("sk_live_", "rk_live_")),
                )
    findings: list[Finding] = []
    for key, (locs, evidence, payment, exposed) in groups.items():
        # Env declarations first, then browser uses, so the primary location is the root cause.
        order = sorted(
            range(len(locs)), key=lambda i: (locs[i].note != f"{key} declared", locs[i].note == "referenced")
        )
        findings.append(
            make(
                "VS-KEY-002",
                [locs[i] for i in order],
                [evidence[i] for i in order],
                classification="Confirmed" if exposed else "Likely",
                confidence="high" if exposed else "medium",
                severity="critical" if payment else "high",
                preconditions=["The variable or literal holds a real secret key in deployment."]
                + (
                    []
                    if exposed
                    else [
                        "The variable is also read by browser code or declared with this name in the deployment's environment."
                    ]
                ),
                title=None if key.startswith("literal:") else f"Secret `{key}` is exposed to the browser",
            )
        )
    for rel, sf in project.files.items():
        for m in _BROWSER_SDK_RE.finditer(sf.text):
            line = sf.lines.line_of(m.start())
            note = (
                f"{rel}:{line} sets `dangerouslyAllowBrowser: true`, so the SDK runs in the browser with its API key."
            )
            owner = next((f for f in findings if rel in f.files()), None)
            if owner is not None:
                if not any(loc.file == rel and loc.line == line for loc in owner.locations):
                    owner.locations.append(Location(rel, line, "browser SDK"))
                owner.evidence.append(note)
                continue
            findings.append(
                make(
                    "VS-KEY-002",
                    [Location(rel, line, "browser SDK")],
                    [note],
                    classification="Likely",
                    confidence="medium",
                    preconditions=["The client is given a real secret key rather than a short-lived token."],
                )
            )
    return findings


_AI_CALL_RE = re.compile(
    r"\.chat\.completions\.create\s*\(|\.responses\.create\s*\(|\.images\.generate\s*\(|"
    r"\.messages\.(?:create|stream)\s*\(|\b(?:generateText|streamText|generateObject|streamObject)\s*\(|"
    r"\.generateContent(?:Stream)?\s*\(|\.completions\.create\s*\("
)
_EMAIL_CALL_RE = re.compile(r"\.emails\.send\s*\(|\bsgMail\.send(?:Multiple)?\s*\(|\.sendMail\s*\(")
_LIMITER_RE = re.compile(r"ratelimit|rate_limit|ratelimiter|\blimiter\b|throttl|@upstash/ratelimit", re.I)
_QUOTA_RE = re.compile(r"\bcredits?\b|\bquota\b|\busage_?limit\b|\bremaining_?(?:credits|requests)\b", re.I)
_COSTLY_KINDS = {"route", "action", "pages-api", "edge-function"}


def check_rate_limits(project: Project, flows: list[Flow]) -> list[Finding]:
    findings: list[Finding] = []
    middleware_limited = any(sf.kind == "middleware" and _LIMITER_RE.search(sf.text) for sf in project.files.values())
    for flow in flows:
        entry = flow.entry
        if project.files[entry.file].kind not in _COSTLY_KINDS or flow.signature_checks:
            continue
        call: tuple[str, int, str] | None = None
        for fn in flow.functions:
            sf = project.files[fn.file]
            ai = _AI_CALL_RE.search(fn.body)
            mail = _EMAIL_CALL_RE.search(fn.body)
            sms = re.search(r"\.messages\.create\s*\(", fn.body) if re.search(r"twilio", sf.text, re.I) else None
            m = sms or ai or mail
            if m:
                what = "sends an SMS" if m is sms else "calls an AI model" if m is ai else "sends email"
                call = (sf.rel, sf.lines.line_of(fn.body_offset + m.start()), what)
                break
        if call is None:
            continue
        text = _flow_text(flow)
        if middleware_limited or _LIMITER_RE.search(text) or _QUOTA_RE.search(text):
            continue
        anonymous = not flow.authenticated
        findings.append(
            make(
                "VS-RATE-001",
                [Location(entry.file, entry.line, f"entry point {entry.name}"), Location(call[0], call[1], call[2])],
                [
                    f"Call path: {' → '.join(_trail(flow))}.",
                    f"{call[0]}:{call[1]} {call[2]} on every request.",
                    "No rate limiter (ratelimit, limiter, throttle) or credits/quota check on the traced "
                    "path or in middleware.",
                    "The caller is not authenticated, so anyone can call it."
                    if anonymous
                    else "The caller must be signed in, but nothing limits how often one account calls it.",
                ],
                classification="Likely",
                confidence="low",
                severity="high" if anonymous else "medium",
                preconditions=[
                    "No platform-level limit (Vercel Firewall rate-limit rule, API gateway, WAF) "
                    "protects this path; none was visible in the repository.",
                ],
            )
        )
    return findings
