"""Parses Supabase SQL migrations into a model of tables, RLS, policies,
functions and storage buckets."""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from pathlib import Path

from vibeshield.textutil import LineIndex, match_bracket, split_top_level, strip_sql

OWNER_COLUMNS = frozenset({"user_id", "owner_id", "profile_id", "author_id", "created_by", "account_id", "customer_id"})
TENANT_COLUMNS = frozenset({"org_id", "organization_id", "tenant_id", "team_id", "workspace_id", "company_id"})

_IDENT = r'"?(\w+)"?'
_TABLE_RE = re.compile(rf"create\s+table\s+(?:if\s+not\s+exists\s+)?(?:{_IDENT}\.)?{_IDENT}\s*\(", re.I)
_RLS_RE = re.compile(
    rf"alter\s+table\s+(?:if\s+exists\s+)?(?:only\s+)?(?:{_IDENT}\.)?{_IDENT}\s+"
    r"enable\s+row\s+level\s+security",
    re.I,
)
_POLICY_RE = re.compile(rf'create\s+policy\s+("[^"]+"|\w+)\s+on\s+(?:{_IDENT}\.)?{_IDENT}(.*?);', re.I | re.S)
_DROP_POLICY_RE = re.compile(rf'drop\s+policy\s+(?:if\s+exists\s+)?("[^"]+"|\w+)\s+on\s+(?:{_IDENT}\.)?{_IDENT}', re.I)
_FUNC_RE = re.compile(rf"create\s+(?:or\s+replace\s+)?function\s+(?:{_IDENT}\.)?{_IDENT}\s*\(", re.I)
_DOLLAR_RE = re.compile(r"\$(\w*)\$")
_REVOKE_RE = re.compile(
    rf"revoke\s+(?:all(?:\s+privileges)?|execute)\s+on\s+(?:all\s+functions\s+in\s+schema\s+\w+|"
    rf"function\s+(?:{_IDENT}\.)?{_IDENT}[^;]*?)\s+from\s+([^;]+);",
    re.I | re.S,
)
_BUCKET_RE = re.compile(r"insert\s+into\s+storage\.buckets\s*\(([^)]*)\)\s*values\s*\(([^)]*)\)", re.I)
_GRANT_EXEC_RE = re.compile(
    rf"grant\s+(?:all(?:\s+privileges)?|execute)\s+on\s+function\s+(?:{_IDENT}\.)?{_IDENT}[^;]*?\s+to\s+([^;]+);",
    re.I | re.S,
)
_TRIGGER_RE = re.compile(
    rf"create\s+(?:or\s+replace\s+)?(?:constraint\s+)?trigger\s+{_IDENT}\s+(before|after|instead\s+of)\s+([^;]*?)"
    rf"\s+on\s+(?:{_IDENT}\.)?{_IDENT}[^;]*?execute\s+(?:function|procedure)\s+(?:{_IDENT}\.)?{_IDENT}\s*\(",
    re.I | re.S,
)
_COLUMN_GRANT_RE = re.compile(
    rf"grant\s+[^;]*?\b(update|insert)\s*\(([^)]*)\)[^;]*?\bon\s+(?:table\s+)?(?:{_IDENT}\.)?{_IDENT}",
    re.I | re.S,
)
_FK_AUTH_RE = re.compile(
    rf"alter\s+table\s+(?:only\s+)?(?:if\s+exists\s+)?(?:{_IDENT}\.)?{_IDENT}\s+add\s+constraint\s+{_IDENT}\s+"
    r'foreign\s+key\s*\(\s*"?(\w+)"?\s*\)\s*references\s+"?auth"?\."?users"?',
    re.I,
)
_TABLE_PRIV_RE = re.compile(
    rf"\b(grant|revoke)\s+([\w\s,]+?)\s+on\s+(?:table\s+)?(?:{_IDENT}\.)?{_IDENT}\s+(?:to|from)\s+([^;]+);",
    re.I,
)
_QUOTED_IDENT_RE = re.compile(r'"(\w+)"')

# Columns whose value grants privileges or paid features. If the row owner can
# write them, they can promote themselves.
PRIVILEGE_COLUMN_RE = re.compile(
    r"(is_)?(super_?)?admin|is_superuser|(is_)?staff|(is_)?moderator|(user_|app_)?roles?|permissions?|access_level",
    re.I,
)
# Only meaningful on a table that describes the user (profiles, accounts, members).
STATUS_COLUMN_RE = re.compile(r"(is_|email_)?verified|(is_)?approved|(is_)?banned|(is_)?suspended", re.I)
BILLING_COLUMN_RE = re.compile(
    r"(is_)?(pro|premium|paid|subscribed)|plan|tier|subscription(_\w+)?|credits?|balance|quota(_\w+)?|"
    r"(\w+_)?(trial|pro|premium)_(ends?|expires?)(_at)?",
    re.I,
)
PUBLIC_INTENT_RE = re.compile(r"public|everyone|anyone|anon(ymous)?\b|world|all users", re.I)


def normalise_sql_expr(expr: str) -> str:
    """Remove identifier quoting and the (select auth.uid()) wrapper so that
    pg_dump output and hand-written migrations compare the same way."""
    expr = _QUOTED_IDENT_RE.sub(r"\1", expr)
    expr = re.sub(r"\(\s*select\s+(auth\.\w+\(\))\s*(?:as\s+\w+\s*)?\)", r"\1", expr, flags=re.I)
    return expr


_UID_COMPARE = re.compile(
    r"(\w+|\])\s*(?:::\w+)?\s*=\s*auth\.uid\(\)|auth\.uid\(\)\s*(?:::\w+)?\s*(?:=|in\b)|"
    r"auth\.jwt\(\)",
    re.I,
)


@dataclass
class Column:
    name: str
    definition: str


@dataclass
class Table:
    schema: str
    name: str
    file: str
    line: int
    columns: list[Column] = field(default_factory=list)
    rls_enabled: bool = False
    auth_fk_columns: set[str] = field(default_factory=set)
    column_grants: dict[str, set[str]] = field(default_factory=dict)
    # role -> True when that role holds table-wide UPDATE after all migrations.
    table_update: dict[str, bool] = field(default_factory=dict)

    def role_can_update_all_columns(self, role: str) -> bool:
        """Supabase grants ALL on public tables to anon and authenticated by default."""
        return self.table_update.get(role, True)

    @property
    def qualified(self) -> str:
        return f"{self.schema}.{self.name}"

    def owner_columns(self) -> list[str]:
        cols = [c.name for c in self.columns if c.name in OWNER_COLUMNS]
        for col in self.columns:
            fk = col.name in self.auth_fk_columns and col.name != "id"
            if (fk or re.search(r"references\s+auth\.users", col.definition, re.I)) and col.name not in cols:
                cols.append(col.name)
        return cols

    def tenant_columns(self) -> list[str]:
        return [c.name for c in self.columns if c.name in TENANT_COLUMNS]

    def is_owned(self) -> bool:
        return bool(self.owner_columns() or self.tenant_columns())


@dataclass
class Policy:
    name: str
    schema: str
    table: str
    command: str
    roles: list[str]
    using: str | None
    check: str | None
    file: str
    line: int
    permissive: bool = True


@dataclass
class DroppedPolicy:
    """A policy removed by a later DROP POLICY, kept so checks can compare
    what a table allowed before and after a migration."""

    policy: Policy
    file: str
    line: int


@dataclass
class Function:
    schema: str
    name: str
    args: str
    returns: str
    security_definer: bool
    body: str
    file: str
    line: int
    revoked_from: set[str] = field(default_factory=set)
    granted_to: set[str] = field(default_factory=set)
    search_path: bool = False

    @property
    def table_access(self) -> bool:
        """True when the body reads or writes a table."""
        return bool(re.search(r"\b(from|update|into|join)\s+[\w.]+", self.body, re.I))


@dataclass
class Trigger:
    table: str
    timing: str
    events: str
    function: str
    file: str
    line: int


@dataclass
class Bucket:
    id: str
    public: bool
    file: str
    line: int


@dataclass
class SqlModel:
    tables: dict[str, Table] = field(default_factory=dict)
    policies: list[Policy] = field(default_factory=list)
    functions: dict[str, Function] = field(default_factory=dict)
    buckets: dict[str, Bucket] = field(default_factory=dict)
    triggers: list[Trigger] = field(default_factory=list)
    files: list[str] = field(default_factory=list)
    # Policies that a later DROP POLICY removed, with where the drop happened.
    dropped_policies: list[DroppedPolicy] = field(default_factory=list)

    def table(self, name: str, schema: str = "public") -> Table | None:
        return self.tables.get(f"{schema}.{name}")

    def policies_for(self, name: str, schema: str = "public") -> list[Policy]:
        return [p for p in self.policies if p.table == name and p.schema == schema]

    def is_restrictive(self, expr: str | None, _depth: int = 0) -> bool:
        """True when a policy expression ties access to the caller's identity."""
        if not expr:
            return False
        normalised = normalise_sql_expr(expr)
        if re.fullmatch(r"\(*\s*false\s*\)*", normalised.strip(), re.I):
            return True  # deny-all policy
        if _UID_COMPARE.search(normalised):
            return True
        if _depth > 2:
            return False
        for call in re.findall(r"(?:(\w+)\.)?(\w+)\s*\(", normalised):
            func = self.functions.get(call[1].lower())
            if func and self.is_restrictive(func.body, _depth + 1):
                return True
        return False


def uid_columns(expr: str | None) -> set[str]:
    """Columns compared with auth.uid() in a policy expression."""
    if not expr:
        return set()
    expr = normalise_sql_expr(expr)
    cols = set(re.findall(r"(\w+)\s*(?:::\w+)?\s*=\s*auth\.uid\(\)", expr, re.I))
    cols |= set(re.findall(r"auth\.uid\(\)\s*(?:::\w+)?\s*=\s*(?:\w+\.)?(\w+)", expr, re.I))
    return {c.lower() for c in cols}


def _unquote(value: str) -> str:
    value = value.strip()
    if len(value) >= 2 and value[0] in "'\"" and value[-1] == value[0]:
        return value[1:-1]
    return value


def _clause(body: str, keyword: str) -> str | None:
    match = re.search(keyword + r"\s*\(", body, re.I)
    if not match:
        return None
    start = match.end() - 1
    end = match_bracket(body, start)
    if end == -1:
        return None
    return body[start + 1 : end].strip()


def parse_sql_file(model: SqlModel, path: Path, rel: str) -> None:
    parse_sql_text(model, path.read_text(encoding="utf-8", errors="replace"), rel)


def parse_sql_text(model: SqlModel, raw: str, rel: str) -> None:
    """Add the statements in ``raw`` (the text of the file ``rel``) to ``model``.

    Files must be parsed in the order they are applied: a later statement can
    drop a policy or revoke a grant made by an earlier file.
    """
    text = strip_sql(raw)
    lines = LineIndex(raw)
    model.files.append(rel)

    for m in _TABLE_RE.finditer(text):
        schema = (m.group(1) or "public").lower()
        name = m.group(2).lower()
        end = match_bracket(text, m.end() - 1)
        body = text[m.end() : end] if end != -1 else ""
        columns = []
        for part in split_top_level(body):
            first = part.split()[0].strip('"').lower() if part.split() else ""
            if first in {"constraint", "primary", "unique", "foreign", "check", "exclude"}:
                continue
            columns.append(Column(first, part))
        key = f"{schema}.{name}"
        existing = model.tables.get(key)
        table = Table(schema, name, rel, lines.line_of(m.start()), columns)
        if existing:
            table.rls_enabled = existing.rls_enabled
        model.tables[key] = table

    for m in _RLS_RE.finditer(text):
        key = f"{(m.group(1) or 'public').lower()}.{m.group(2).lower()}"
        if key in model.tables:
            model.tables[key].rls_enabled = True
        else:
            model.tables[key] = Table(key.split(".")[0], key.split(".")[1], rel, lines.line_of(m.start()), [], True)

    # Offsets of the policies created in this file, so a DROP POLICY only removes earlier ones.
    created_here: dict[int, int] = {}
    for m in _POLICY_RE.finditer(text):
        body = m.group(4)
        cmd_match = re.search(r"\bfor\s+(all|select|insert|update|delete)\b", body, re.I)
        roles_match = re.search(r'\bto\s+([\w\s,"]+?)(?=\s+using|\s+with\s+check|\s*$)', body, re.I)
        roles = [r.strip().strip('"').lower() for r in roles_match.group(1).split(",")] if roles_match else ["public"]
        using = _clause(body, r"\busing")
        check = _clause(body, r"\bwith\s+check")
        model.policies.append(
            Policy(
                name=_unquote(m.group(1)),
                schema=(m.group(2) or "public").lower(),
                table=m.group(3).lower(),
                command=cmd_match.group(1).lower() if cmd_match else "all",
                roles=roles,
                using=normalise_sql_expr(using) if using is not None else None,
                check=normalise_sql_expr(check) if check is not None else None,
                file=rel,
                line=lines.line_of(m.start()),
                permissive=not re.search(r"\bas\s+restrictive\b", body, re.I),
            )
        )
        created_here[id(model.policies[-1])] = m.start()

    for m in _DROP_POLICY_RE.finditer(text):
        drop_name, quoted = _unquote(m.group(1)), m.group(1).startswith('"')
        drop_on = ((m.group(2) or "public").lower(), m.group(3).lower())
        kept: list[Policy] = []
        for p in model.policies:
            if (
                (p.schema, p.table) == drop_on
                and (p.name == drop_name or (not quoted and p.name.lower() == drop_name.lower()))
                and created_here.get(id(p), -1) < m.start()
            ):
                model.dropped_policies.append(DroppedPolicy(p, rel, lines.line_of(m.start())))
            else:
                kept.append(p)
        model.policies[:] = kept

    for m in _FUNC_RE.finditer(text):
        args_end = match_bracket(text, m.end() - 1)
        if args_end == -1:
            continue
        dollar = _DOLLAR_RE.search(text, args_end)
        if not dollar:
            continue
        tag = dollar.group(0)
        body_end = text.find(tag, dollar.end())
        if body_end == -1:
            continue
        stmt_end = text.find(";", body_end + len(tag))
        stmt_end = len(text) if stmt_end == -1 else stmt_end
        header = text[args_end : dollar.start()] + " " + text[body_end + len(tag) : stmt_end]
        returns = re.search(r'returns\s+(setof\s+)?"?([\w.]+)"?', header, re.I)
        name = m.group(2).lower()
        model.functions[name] = Function(
            schema=(m.group(1) or "public").lower(),
            name=name,
            args=text[m.end() : args_end],
            returns=(returns.group(2).lower() if returns else ""),
            security_definer=bool(re.search(r"security\s+definer", header, re.I)),
            search_path=bool(re.search(r"\bset\s+\"?search_path", header, re.I)),
            body=normalise_sql_expr(text[dollar.end() : body_end]),
            file=rel,
            line=lines.line_of(m.start()),
        )

    # A revoke cancels grants made by earlier files. Grants in this same file are
    # applied after its revokes, the usual "revoke from public; grant to x" shape.
    for m in _REVOKE_RE.finditer(text):
        revoke_roles = {r.strip().strip('"').lower() for r in m.group(3).split(",")}
        if m.group(2):
            func = model.functions.get(m.group(2).lower())
            targets = [func] if func else []
        else:
            targets = list(model.functions.values())
        for func in targets:
            func.revoked_from |= revoke_roles
            func.granted_to -= revoke_roles

    for m in _GRANT_EXEC_RE.finditer(text):
        func = model.functions.get(m.group(2).lower())
        if func:
            func.granted_to |= {r.strip().strip('"').lower() for r in m.group(3).split(",")}

    for m in _TRIGGER_RE.finditer(text):
        model.triggers.append(
            Trigger(
                table=m.group(5).lower(),
                timing=m.group(2).lower(),
                events=m.group(3).lower(),
                function=m.group(7).lower(),
                file=rel,
                line=lines.line_of(m.start()),
            )
        )

    for m in _COLUMN_GRANT_RE.finditer(text):
        key = f"{(m.group(3) or 'public').lower()}.{m.group(4).lower()}"
        granted_cols = {c.strip().strip('"').lower() for c in m.group(2).split(",")}
        if key in model.tables:
            model.tables[key].column_grants.setdefault(m.group(1).lower(), set()).update(granted_cols)

    for m in _TABLE_PRIV_RE.finditer(text):
        privileges = m.group(2).lower()
        if re.search(r"\b(function|schema|sequence)\b", privileges) or "(" in privileges:
            continue
        if not re.search(r"\b(all|update)\b", privileges):
            continue
        key = f"{(m.group(3) or 'public').lower()}.{m.group(4).lower()}"
        if key not in model.tables:
            continue
        granted = m.group(1).lower() == "grant"
        for role in m.group(5).split(","):
            role = role.strip().strip('"').lower()
            if role in {"public", "anon", "authenticated"}:
                model.tables[key].table_update[role] = granted
                if role == "public":
                    model.tables[key].table_update["authenticated"] = granted
                    model.tables[key].table_update["anon"] = granted

    for m in _FK_AUTH_RE.finditer(text):
        key = f"{(m.group(1) or 'public').lower()}.{m.group(2).lower()}"
        if key in model.tables:
            model.tables[key].auth_fk_columns.add(m.group(4).lower())

    for m in _BUCKET_RE.finditer(text):
        cols = [c.strip().strip('"').lower() for c in m.group(1).split(",")]
        vals = [v.strip() for v in split_top_level(m.group(2))]
        row = dict(zip(cols, vals, strict=False))
        bucket_id = _unquote(row.get("id") or row.get("name") or "")
        public = row.get("public", "false").lower() == "true"
        model.buckets[bucket_id] = Bucket(bucket_id, public, rel, lines.line_of(m.start()))


def load_sql(root: Path, files: list[Path]) -> SqlModel:
    model = SqlModel()
    for path in files:
        parse_sql_file(model, path, path.relative_to(root).as_posix())
    return model
