"""Ready-to-apply SQL fixes for database findings, checked by a re-scan.

``attach_fixes`` writes a migration snippet into ``Finding.fix`` for each
finding the database can close on its own: a table without RLS, a policy that
is not owner-scoped, an owner-writable privilege column, a SECURITY DEFINER
function open to clients, and a storage policy without a folder check.
``combined_migration`` joins them into one migration file, and
``verify_fixes`` re-runs the audit on a copy of the project with that file
added, so the user sees which findings it closes and that it opens none.

The snippets are conservative: they tighten access, never loosen it, and
leave anything they cannot scope safely (no column that holds the user id, a
code-level bug) to a person. Every one must still be reviewed and tested
against a branch database before it is applied.
"""

from __future__ import annotations

import os
import re
import shutil
import tempfile
from collections.abc import Callable
from dataclasses import dataclass, field
from pathlib import Path

from vibeshield import __version__
from vibeshield.audit import MAX_FILE_BYTES, SKIP_DIRS, AuditResult, run_audit
from vibeshield.checks import _IDENTITY_TABLE_RE, _public_read
from vibeshield.jsmodel import JS_EXTENSIONS
from vibeshield.model import Finding
from vibeshield.sqlmodel import (
    _POLICY_RE,
    BILLING_COLUMN_RE,
    PRIVILEGE_COLUMN_RE,
    STATUS_COLUMN_RE,
    Column,
    Policy,
    SqlModel,
    Table,
    _clause,
    _unquote,
    normalise_sql_expr,
)
from vibeshield.textutil import LineIndex, split_top_level, strip_sql

FIX_MIGRATION = "99999999999999_vibeshield_fixes.sql"

_CLIENT_ROLES = {"public", "anon", "authenticated"}
_UID = "(select auth.uid())"
_FOLDER_GUARD = f"(storage.foldername(name))[1] = {_UID}::text"
# Expressions that only say "signed in" (or nothing at all); a rewrite replaces them.
_TRIVIAL_RE = re.compile(
    r"\(*\s*(?:true|auth\.uid\(\)\s+is\s+not\s+null|auth\.role\(\)\s*=\s*'authenticated'(?:::text)?)\s*\)*",
    re.I,
)
_AUTH_USERS_RE = re.compile(r'references\s+"?auth"?\s*\.\s*"?users"?', re.I)
_SIMPLE_IDENT_RE = re.compile(r"[a-z_][a-z0-9_$]*")
_RESERVED_WORDS = (
    "all analyse analyze and any array as asc asymmetric both case cast check collate column constraint "
    "create current_catalog current_date current_role current_time current_timestamp current_user "
    "default deferrable desc distinct do else end except false fetch for foreign from grant group having "
    "in initially intersect into lateral leading limit localtime localtimestamp not null offset on only "
    "or order placing primary references returning select session_user some symmetric table then to "
    "trailing true union unique user using variadic when where window with "
)
_RESERVED = frozenset(_RESERVED_WORDS.split())
_ARG_MODES = {"in", "out", "inout", "variadic"}
# First word of a multi-word type -> words that continue it. Used to tell
# `double precision` (a type) from `amount integer` (a name and a type).
_TYPE_CONTINUES = {
    "double": {"precision"},
    "character": {"varying"},
    "char": {"varying"},
    "bit": {"varying"},
    "national": {"character", "char"},
    "time": {"with", "without"},
    "timestamp": {"with", "without"},
    "interval": {"year", "month", "day", "hour", "minute", "second"},
}


class _NoFix(Exception):
    """A generator cannot close the finding safely; the message says why."""


@dataclass
class FixCheck:
    """What the re-scan with the migration applied found."""

    resolved: list[Finding] = field(default_factory=list)
    remaining: list[Finding] = field(default_factory=list)
    introduced: list[Finding] = field(default_factory=list)


# -- public API -----------------------------------------------------------------


def attach_fixes(result: AuditResult) -> None:
    """Set ``finding.fix`` to a migration snippet for every finding that has one."""
    for finding in result.findings:
        if finding.kind != "vulnerability":
            continue
        try:
            finding.fix = _fix_for(result, finding)
        except _NoFix:
            continue


def combined_migration(result: AuditResult) -> str:
    """One migration that applies every fix, or "" when nothing is fixable."""
    blocks: list[tuple[Finding, str]] = []
    skipped: list[tuple[Finding, str]] = []
    seen: set[str] = set()
    for finding in result.findings:
        if finding.kind != "vulnerability":
            continue
        snippet = finding.fix
        reason = "needs a code change, see the audit report"
        if not snippet and finding.rule_id in _GENERATORS:
            try:
                snippet = _fix_for(result, finding)
            except _NoFix as exc:
                reason = str(exc)
        if not snippet:
            skipped.append((finding, reason))
        elif snippet not in seen:
            seen.add(snippet)
            blocks.append((finding, snippet))
    if not blocks:
        return ""

    header = [
        "-- VibeShield fixes",
        f"-- Generated by VibeShield {__version__} from a static audit of this project's migrations.",
        "--",
        "-- Review every statement before applying it. These changes tighten access and can",
        "-- break queries that relied on the old behaviour: test them on a local or branch",
        "-- database first (for example `supabase db reset`), then apply as a normal migration.",
        "--",
        "-- Closes:",
    ]
    header += [f"--   {_finding_label(f)}" for f, _ in blocks]
    if skipped:
        header += ["--", "-- Not fixed here:"]
        header += [f"--   {_finding_label(f)}: {_one_line(reason)}" for f, reason in skipped]
    body = [f"-- {_finding_label(f)}\n{snippet.rstrip()}" for f, snippet in blocks]
    return "\n".join(header) + "\n\n" + "\n\n".join(body) + "\n"


def verify_fixes(result: AuditResult, migration: str) -> FixCheck:
    """Re-audit a copy of the project with ``migration`` added as the last migration."""
    check = FixCheck()
    before = {f.fingerprint: f for f in result.findings if _comparable(f)}
    known = set(before) | {f.fingerprint for f in result.rejected}
    with tempfile.TemporaryDirectory(prefix="vibeshield-fix-") as tmp:
        copy = Path(tmp) / "project"
        _copy_project(result.root, copy)
        target = copy / "supabase" / "migrations" / FIX_MIGRATION
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(migration, encoding="utf-8")
        rescanned = run_audit(copy, scanners=[])
    after = {f.fingerprint: f for f in rescanned.findings if _comparable(f)}
    for fingerprint, finding in before.items():
        (check.remaining if fingerprint in after else check.resolved).append(finding)
    check.introduced = [f for fp, f in after.items() if fp not in known]
    return check


# -- generators -----------------------------------------------------------------


def _fix_for(result: AuditResult, finding: Finding) -> str:
    generator = _GENERATORS.get(finding.rule_id)
    if generator is None:
        raise _NoFix("needs a code change, see the audit report")
    return generator(result, finding)


def _fix_missing_rls(result: AuditResult, finding: Finding) -> str:
    """VS-RLS-001: enable RLS and add owner (or membership) policies."""
    sql = result.sql
    table = _table_of(sql, finding.primary.note)
    name = _qualified(table.schema, table.name)
    parts = [f"alter table {name} enable row level security;"]
    try:
        guard: str | None = _access_guard(sql, table)
    except _NoFix:
        guard = None
    existing = sql.policies_for(table.name, table.schema)
    if existing:
        parts.insert(0, "-- The policies already written for this table take effect once RLS is on.")
        for policy in existing:
            if guard and table.is_owned() and _is_weak(sql, policy) and not _public_select(table, policy):
                parts.append(_rewrite_policy(result.root, table, policy, guard))
    elif guard:
        owned_by_user = _user_column(table) is not None
        parts.insert(
            0,
            f"-- Each signed-in user reads and changes only their own rows ({_guard_summary(sql, table)})."
            if owned_by_user
            else f"-- Signed-in users reach only the rows of tenants they belong to ({_guard_summary(sql, table)}).",
        )
        scope = "own" if owned_by_user else "member"
        for command in ("select", "insert", "update", "delete"):
            policy_name = _ident(f"vibeshield: {scope} rows {command}")
            parts.append(f"drop policy if exists {policy_name} on {name};")
            parts.append(_policy_sql(policy_name, name, command, ["authenticated"], guard, guard))
    else:
        parts.insert(
            0,
            "-- No column ties rows to a user, so no policy is created. With RLS on and no policy,\n"
            "-- anon and authenticated can read and write nothing (deny-all); the service role still can.\n"
            "-- Add policies for the access the app needs.",
        )
    if guard:
        parts += _column_lockdown(table, _write_commands(sql, table) or {"insert", "update"})
    return "\n".join(parts)


def _fix_permissive_policy(result: AuditResult, finding: Finding) -> str:
    """VS-RLS-002: recreate the policy scoped to the row owner."""
    policy = _policy_of(result.sql, finding)
    table = result.sql.table(policy.table, policy.schema)
    if table is None:
        raise _NoFix("the policy's table is not defined in the migrations")
    guard = _access_guard(result.sql, table)
    return "\n".join(
        [
            f"-- Same name, command and roles; access now requires {_guard_summary(result.sql, table)}.",
            _rewrite_policy(result.root, table, policy, guard),
        ]
    )


def _fix_privileged_column(result: AuditResult, finding: Finding) -> str:
    """VS-RLS-003: replace table-wide write grants with column grants."""
    policy = _policy_of(result.sql, finding)
    table = result.sql.table(policy.table, policy.schema)
    if table is None:
        raise _NoFix("the policy's table is not defined in the migrations")
    commands = _write_commands(result.sql, table) | _commands_of(policy)
    lines = _column_lockdown(table, commands)
    if not lines:
        raise _NoFix("no privilege column was recognised on the table")
    return "\n".join(lines)


def _fix_storage_policy(result: AuditResult, finding: Finding) -> str:
    """VS-STORAGE-001: require objects to sit in a folder named after the user id."""
    policy = _policy_of(result.sql, finding)
    if (policy.schema, policy.table) != ("storage", "objects"):
        raise _NoFix("not a policy on storage.objects")
    raw = _raw_policy(result.root, policy)
    original = raw.using if raw.using is not None else raw.check
    notes = ["-- Objects must now sit under a folder named after the user's id (<user id>/file.ext)."]
    if not re.search(r"\bbucket_id\b", original or ""):
        notes.append("-- The original policy names no bucket, so this one covers every bucket too.")
    notes.append("-- Move existing objects, or change the upload path, before applying.")
    storage_table = Table("storage", "objects", policy.file, policy.line)
    return "\n".join([*notes, _rewrite_policy(result.root, storage_table, policy, _FOLDER_GUARD)])


def _fix_rpc(result: AuditResult, finding: Finding) -> str:
    """VS-RPC-001: take EXECUTE away from clients and pin search_path."""
    name = finding.primary.note.removeprefix("function ").strip().lower()
    func = result.sql.functions.get(name)
    if func is None:
        raise _NoFix("the function is not defined in the migrations")
    signature = f"{_qualified(func.schema, func.name)}({', '.join(function_arg_types(func.args))})"
    lines = [
        "-- Only the service role (server code) can call it now. If signed-in users must call it,",
        "-- grant execute to authenticated again and check auth.uid() inside the function instead.",
        f"revoke execute on function {signature} from public, anon, authenticated;",
        f"grant execute on function {signature} to service_role;",
    ]
    if not func.search_path:
        lines += [
            "-- An empty search_path needs every table and function in the body to be schema-qualified",
            "-- (public.wallets, extensions.uuid_generate_v4()); test the function after applying.",
            f"alter function {signature} set search_path = '';",
        ]
    return "\n".join(lines)


_GENERATORS: dict[str, Callable[[AuditResult, Finding], str]] = {
    "VS-RLS-001": _fix_missing_rls,
    "VS-RLS-002": _fix_permissive_policy,
    "VS-RLS-003": _fix_privileged_column,
    "VS-STORAGE-001": _fix_storage_policy,
    "VS-RPC-001": _fix_rpc,
}


# -- model lookups --------------------------------------------------------------


def _table_of(sql: SqlModel, note: str) -> Table:
    key = note.removeprefix("table ").strip().lower()
    table = sql.tables.get(key)
    if table is None:
        raise _NoFix(f"table {key} is not in the parsed migrations")
    return table


def _policy_of(sql: SqlModel, finding: Finding) -> Policy:
    loc = finding.primary
    name = loc.note.removeprefix("policy ")
    for policy in sql.policies:
        if policy.file == loc.file and policy.line == loc.line and policy.name == name:
            return policy
    raise _NoFix("the policy is not in the parsed migrations")


def _holds_user_id(table: Table, column: Column) -> bool:
    if column.name in {"user_id", "owner_id"}:
        return True
    return column.name in table.auth_fk_columns or bool(_AUTH_USERS_RE.search(column.definition))


def _user_column(table: Table) -> str | None:
    """The column that holds the auth user id: a reference to auth.users first."""
    candidates = [c for c in table.columns if _holds_user_id(table, c)]
    candidates.sort(key=lambda c: c.name not in table.auth_fk_columns and not _AUTH_USERS_RE.search(c.definition))
    return candidates[0].name if candidates else None


def _membership(sql: SqlModel, table: Table) -> tuple[str, Table, str] | None:
    """(tenant column, membership table, its user column) for a tenant-owned table."""
    for tenant in table.tenant_columns():
        options = []
        for other in sql.tables.values():
            if other is table or tenant not in {c.name for c in other.columns}:
                continue
            user_col = _user_column(other)
            if user_col:
                options.append((not re.search(r"member", other.name), other.name, other, user_col))
        if options:
            options.sort(key=lambda o: (o[0], o[1]))
            return tenant, options[0][2], options[0][3]
    return None


def _access_guard(sql: SqlModel, table: Table) -> str:
    """A policy expression that ties a row to the caller."""
    user_col = _user_column(table)
    if user_col:
        return f"{_UID} = {_ident(user_col)}"
    membership = _membership(sql, table)
    if membership:
        tenant, members, member_col = membership
        return (
            # Policy text for the generated migration, built from identifiers in the user's own schema.
            f"{_ident(tenant)} in (select m.{_ident(tenant)} from {_qualified(members.schema, members.name)} m "  # noqa: S608
            f"where m.{_ident(member_col)} = {_UID})"
        )
    raise _NoFix("no column was found that holds the user id or a tenant membership")


def _guard_summary(sql: SqlModel, table: Table) -> str:
    user_col = _user_column(table)
    if user_col:
        return f"{user_col} = auth.uid()"
    membership = _membership(sql, table)
    if membership:
        tenant, members, _ = membership
        return f"{tenant} must be one of the caller's rows in {members.schema}.{members.name}"
    return "a check on the caller"


def _is_weak(sql: SqlModel, policy: Policy) -> bool:
    """Mirror check_rls: a client policy whose expressions do not identify the caller."""
    if not policy.permissive or not set(policy.roles) & _CLIENT_ROLES:
        return False
    exprs: list[str | None] = []
    if policy.command in {"select", "update", "delete", "all"}:
        exprs.append(policy.using)
    if policy.command in {"insert", "update", "all"} and policy.check is not None:
        exprs.append(policy.check)
    if policy.command == "insert" and policy.check is None:
        exprs.append(None)
    return any(not sql.is_restrictive(expr) for expr in exprs)


def _public_select(table: Table, policy: Policy) -> bool:
    """A SELECT policy that is public on purpose (VS-RLS-004); left as it is."""
    return policy.command == "select" and _public_read(table, policy) is not None


def _commands_of(policy: Policy) -> set[str]:
    if policy.command == "all":
        return {"insert", "update"}
    return {policy.command} & {"insert", "update"}


def _write_commands(sql: SqlModel, table: Table) -> set[str]:
    commands: set[str] = set()
    for policy in sql.policies_for(table.name, table.schema):
        if policy.permissive and {"authenticated", "public"} & set(policy.roles):
            commands |= _commands_of(policy)
    return commands


def _sensitive_columns(table: Table) -> list[str]:
    """Mirror check_privileged_columns: columns a row owner must not set."""
    identity = bool(_IDENTITY_TABLE_RE.search(table.name))
    return [
        c.name
        for c in table.columns
        if PRIVILEGE_COLUMN_RE.fullmatch(c.name)
        or (identity and (STATUS_COLUMN_RE.fullmatch(c.name) or BILLING_COLUMN_RE.fullmatch(c.name)))
    ]


def _column_lockdown(table: Table, commands: set[str]) -> list[str]:
    sensitive = _sensitive_columns(table)
    if not sensitive:
        return []
    name = _qualified(table.schema, table.name)
    keys = set(table.owner_columns()) | set(table.tenant_columns()) | {"id"}
    lines = [
        f"-- Signed-in users can no longer write {', '.join(sensitive)}; change them from server code",
        "-- with the service role, or through a function that checks the caller.",
    ]
    for command in ("insert", "update"):
        if command not in commands:
            continue
        allowed = [
            c.name
            for c in table.columns
            if c.name not in sensitive
            and not re.search(r"generated\s+always", c.definition, re.I)
            and (command == "insert" or (c.name not in keys and not re.search(r"primary\s+key", c.definition, re.I)))
        ]
        lines.append(f"revoke {command} on table {name} from anon, authenticated;")
        if allowed:
            lines.append(f"grant {command} ({', '.join(_ident(c) for c in allowed)}) on table {name} to authenticated;")
    return lines


# -- SQL text -------------------------------------------------------------------


@dataclass
class _RawPolicy:
    name_sql: str
    using: str | None
    check: str | None


def _raw_policy(root: Path, policy: Policy) -> _RawPolicy:
    """The policy as written in its file, so a rewrite keeps the user's own expressions."""
    fallback = _RawPolicy(_ident(policy.name), policy.using, policy.check)
    try:
        raw = (root / policy.file).read_text(encoding="utf-8", errors="replace")
    except OSError:
        return fallback
    text, lines = strip_sql(raw), LineIndex(raw)
    for m in _POLICY_RE.finditer(text):
        if lines.line_of(m.start()) != policy.line or _unquote(m.group(1)) != policy.name:
            continue
        written = m.group(1)
        # Postgres folds an unquoted name to lower case.
        name_sql = written if written.startswith('"') else _ident(written.lower())
        body = m.group(4)
        return _RawPolicy(name_sql, _flatten(_clause(body, r"\busing")), _flatten(_clause(body, r"\bwith\s+check")))
    return fallback


def _flatten(expr: str | None) -> str | None:
    if expr is None:
        return None
    return re.sub(r"\s*\n\s*", " ", expr).strip()


def _scoped(original: str | None, guard: str) -> str:
    """``original`` narrowed by ``guard``; a bare "signed in" check is replaced."""
    if original is None or not original.strip() or _TRIVIAL_RE.fullmatch(normalise_sql_expr(original).strip()):
        return guard
    return f"({original}) and {guard}"


def _rewrite_policy(root: Path, table: Table, policy: Policy, guard: str) -> str:
    raw = _raw_policy(root, policy)
    name = _qualified(table.schema, table.name)
    using = _scoped(raw.using, guard)
    check = _scoped(raw.check if raw.check is not None else raw.using, guard)
    return "\n".join(
        [
            f"drop policy if exists {raw.name_sql} on {name};",
            _policy_sql(raw.name_sql, name, policy.command, policy.roles, using, check, not policy.permissive),
        ]
    )


def _policy_sql(
    name_sql: str, table: str, command: str, roles: list[str], using: str, check: str, restrictive: bool = False
) -> str:
    lines = [f"create policy {name_sql} on {table}"]
    if restrictive:
        lines.append("  as restrictive")
    lines.append(f"  for {command}")
    lines.append(f"  to {', '.join(_ident(r) for r in roles)}")
    if command in {"select", "update", "delete", "all"}:
        lines.append(f"  using ({using})")
    if command in {"insert", "update", "all"}:
        lines.append(f"  with check ({check})")
    return "\n".join(lines) + ";"


def _ident(name: str) -> str:
    if _SIMPLE_IDENT_RE.fullmatch(name) and name not in _RESERVED:
        return name
    return '"' + name.replace('"', '""') + '"'


def _qualified(schema: str, name: str) -> str:
    return f"{_ident(schema)}.{_ident(name)}"


def function_arg_types(args: str) -> list[str]:
    """Argument types for a function signature: names, defaults and OUT arguments removed."""
    types: list[str] = []
    for part in split_top_level(args):
        part = re.split(r"\s+default\s+|\s*:?=\s*", part, maxsplit=1, flags=re.I)[0]
        words = part.split()
        mode = "in"
        if len(words) > 1 and words[0].lower() in _ARG_MODES:
            mode = words.pop(0).lower()
        if mode == "out" or not words:
            continue
        if len(words) > 1:
            first, second = (re.sub(r"\(.*", "", w).lower() for w in words[:2])
            unnamed = first in _TYPE_CONTINUES and (second in _TYPE_CONTINUES[first] or words[1].startswith("("))
            if not unnamed:
                words = words[1:]
        arg_type = " ".join(words)
        types.append(f"variadic {arg_type}" if mode == "variadic" else arg_type)
    return types


def _finding_label(finding: Finding) -> str:
    where = f"{finding.primary.file}:{finding.primary.line}"
    return f"{finding.id} ({finding.rule_id}) {_one_line(finding.title)} [{where}]"


def _one_line(text: str) -> str:
    return " ".join(text.split())


# -- re-scan --------------------------------------------------------------------


def _comparable(finding: Finding) -> bool:
    # The re-scan runs no external scanners, so only VibeShield's own findings compare.
    return finding.kind == "vulnerability" and finding.source == "vibeshield"


def _copy_project(src: Path, dst: Path) -> None:
    """Copy the files the audit reads (see audit.discover), nothing else."""
    for dirpath, dirnames, filenames in os.walk(src):
        dirnames[:] = [d for d in dirnames if d not in SKIP_DIRS and not d.startswith(".git")]
        for name in filenames:
            path = Path(dirpath) / name
            if path.is_symlink():
                continue
            rel = path.relative_to(src)
            source = path.suffix == ".sql" or path.suffix in JS_EXTENSIONS
            if source and path.stat().st_size > MAX_FILE_BYTES:
                continue  # the audit skips these too
            if not (source or name.startswith(".env") or rel.as_posix() == "package.json"):
                continue
            target = dst / rel
            target.parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(path, target)
