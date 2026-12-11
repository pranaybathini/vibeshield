"""SQL checks across migrations: loosened policies and metadata-based roles."""

from __future__ import annotations

import re

from vibeshield import checks
from vibeshield.checks import make
from vibeshield.model import Finding, Location
from vibeshield.sqlmodel import (
    BILLING_COLUMN_RE,
    PRIVILEGE_COLUMN_RE,
    PUBLIC_INTENT_RE,
    STATUS_COLUMN_RE,
    TENANT_COLUMNS,
    Function,
    Policy,
    SqlModel,
    Table,
)
from vibeshield.textutil import match_bracket, split_top_level

_CLIENT_ROLES = {"public", "anon", "authenticated"}
_DENY_ALL_RE = re.compile(r"\(*\s*false\s*\)*", re.I)
_EXISTS_RE = re.compile(r"\bexists\s*\(", re.I)
_SUBQUERY_RE = re.compile(r"\(\s*select\b", re.I)
_STRING_RE = re.compile(r"'(?:[^']|'')*'")
_FROM_ITEM_RE = re.compile(r"\b(?:from|join)\s+(?:(\w+)\s*\.\s*)?(\w+)(?:\s+(?:as\s+)?(\w+))?", re.I)
_SQL_WORDS = frozenset(
    [
        "select",
        "from",
        "where",
        "and",
        "or",
        "not",
        "exists",
        "in",
        "is",
        "null",
        "true",
        "false",
        "as",
        "on",
        "join",
        "inner",
        "left",
        "right",
        "outer",
        "cross",
        "full",
        "limit",
        "distinct",
        "case",
        "when",
        "then",
        "else",
        "end",
        "any",
        "all",
        "some",
        "like",
        "ilike",
        "between",
        "using",
        "group",
        "by",
        "order",
        "having",
        "lateral",
        "with",
    ]
)
# A visibility switch on the row itself. A later "published rows are readable" policy
# beside the owner's own policy is the usual, intended design.
_ROW_FLAG_RE = re.compile(
    r"is_public|public|published|is_published|visibility|is_visible|visible|shared|is_shared|"
    r"listed|is_listed|is_active|active|status|share_enabled|is_shareable|shareable",
    re.I,
)

# `raw_user_meta_data` (auth.users) and the `user_metadata` JWT claim are both
# writable by the user. `app_metadata` / `raw_app_meta_data` are not.
_USER_META_RE = re.compile(r"\b(?:raw_)?user_meta_?data\b", re.I)
_META_KEY_RE = re.compile(r"\b(?:raw_)?user_meta_?data\b'?\s*\)?\s*(?:->>?|#>>?)\s*'\{?(\w+)", re.I)
_META_PATH_RE = re.compile(r"'\{\s*(?:raw_)?user_meta_?data\s*,\s*(\w+)", re.I)
_ROLE_KEY_RE = re.compile(r"(\w+_)?(role|roles|type|level|tier|group|permissions?)", re.I)
_PRIVILEGED_VALUE_RE = re.compile(r"admin|owner|staff|super|moderator|root|service|manager|internal", re.I)
_INSERT_RE = re.compile(r"\binsert\s+into\s+[\w.\"]+\s*\(", re.I)
_SET_RE = re.compile(r"\bset\s+", re.I)
_COMPARE_AFTER_RE = re.compile(r"\s*'?\s*\)*\s*(?:::\s*\w+\s*\)*\s*)?(=|<>|!=|\bin\b|\bnot\s+in\b|\bis\b)", re.I)
_CONDITION_BEFORE_RE = re.compile(r"\b(if|when|where|and|or)\b[^;]*$", re.I)


def check_policy_history(sql: SqlModel) -> list[Finding]:
    """VS-RLS-005 and VS-AUTH-003 (policy and function side)."""
    return _loosened_policies(sql) + _metadata_roles(sql)


# -- VS-RLS-005 -------------------------------------------------------------------


def _policy_exprs(policy: Policy) -> list[tuple[str, str | None]]:
    """The expressions that decide access for the policy's command, read as VS-RLS-002 reads them."""
    exprs: list[tuple[str, str | None]] = []
    if policy.command in {"select", "update", "delete", "all"}:
        exprs.append(("using", policy.using))
    if policy.command in {"insert", "update", "all"} and policy.check is not None:
        exprs.append(("with check", policy.check))
    if policy.command == "insert" and policy.check is None:
        exprs.append(("with check", None))
    return exprs


def _scoped(sql: SqlModel, expr: str | None) -> bool:
    """True when the expression ties access to the caller (a deny-all policy does not count)."""
    if not expr or _DENY_ALL_RE.fullmatch(expr.strip()):
        return False
    return sql.is_restrictive(expr)


def _overlap(a: str, b: str) -> bool:
    return a == b or "all" in {a, b}


def _client_policy(policy: Policy) -> bool:
    return policy.permissive and bool(set(policy.roles) & _CLIENT_ROLES)


def _blank(text: str, spans: list[tuple[int, int]]) -> str:
    chars = list(text)
    for start, end in spans:
        for i in range(start, end + 1):
            chars[i] = " "
    return "".join(chars)


def _correlated(sql: SqlModel, table: Table, sub: str) -> bool:
    """True when a subquery refers to the outer row, or when that cannot be ruled out."""
    body = _STRING_RE.sub("''", sub)
    if re.search(rf"\b{re.escape(table.name)}\s*\.\s*\w+", body, re.I):
        return True
    inner_names: set[str] = set()
    inner_columns: set[str] = set()
    unknown_inner = False
    for item in _FROM_ITEM_RE.finditer(body):
        name = item.group(2).lower()
        if name == table.name:
            return True  # a self-reference is too ambiguous to call uncorrelated
        inner_names.add(name)
        alias = (item.group(3) or "").lower()
        if alias and alias not in _SQL_WORDS:
            inner_names.add(alias)
        inner = sql.table(name, (item.group(1) or "public").lower())
        if inner is None or not inner.columns:
            unknown_inner = True
        else:
            inner_columns |= {c.name for c in inner.columns}
    if not inner_names:
        return True
    residue = re.sub(r"\b\w+\s*\.\s*\w+\s*(\(\s*\))?", " ", body)  # qualified names and auth.uid()
    residue = re.sub(r"::\s*\w+", " ", residue)
    residue = re.sub(r"\b\w+\s*\(", "(", residue)  # function names
    outer_columns = {c.name for c in table.columns}
    for word in re.findall(r"\b[a-z_]\w*\b", residue, re.I):
        word = word.lower()
        if word in _SQL_WORDS or word in inner_names or word not in outer_columns:
            continue
        if unknown_inner or word not in inner_columns:
            return True
    return False


def _foreign_scope(sql: SqlModel, table: Table, expr: str) -> str | None:
    """The EXISTS subquery that checks the caller owns *some* row elsewhere without
    tying it to this row, when that is the only caller check in ``expr``."""
    spans: list[tuple[int, int]] = []
    for m in _EXISTS_RE.finditer(expr):
        start = m.end() - 1
        if any(s <= start <= e for s, e in spans):
            continue
        end = match_bracket(expr, start)
        if end == -1:
            return None
        spans.append((start, end))
    if not spans or sql.is_restrictive(_blank(expr, spans)):
        return None
    caller_subs = [expr[s + 1 : e] for s, e in spans if sql.is_restrictive(expr[s + 1 : e])]
    if not caller_subs or any(_correlated(sql, table, sub) for sub in caller_subs):
        return None
    # Only the shape where the row points at the table the subquery searches (orders.shop_id
    # -> shops) and the subquery is not a role gate ("caller is an admin") is the mistake.
    for sub in caller_subs:
        if _role_gate(sub) or not _row_links_to(table, sub):
            return None
    return " ".join(caller_subs[0].split())


def _role_gate(sub: str) -> bool:
    """The subquery checks the caller's role or a privilege flag, a deliberate global grant."""
    if any(_PRIVILEGED_VALUE_RE.search(lit) for lit in re.findall(r"'([^']*)'", sub)):
        return True
    return any(PRIVILEGE_COLUMN_RE.fullmatch(word) for word in re.findall(r"\b\w+\b", _STRING_RE.sub("''", sub)))


def _row_links_to(table: Table, sub: str) -> bool:
    """True when the outer table has a column referencing a table the subquery reads."""
    for item in _FROM_ITEM_RE.finditer(_STRING_RE.sub("''", sub)):
        name = item.group(2).lower()
        singular = re.sub(r"ies$", "y", name) if name.endswith("ies") else name.rstrip("s")
        for column in table.columns:
            if column.name in {f"{singular}_id", f"{name}_id"}:
                return True
            if re.search(rf"references\s+(?:\w+\s*\.\s*)?\"?{re.escape(name)}\"?\s*(\(|$|\s)", column.definition, re.I):
                return True
    return False


def _row_flag(table: Table, expr: str) -> bool:
    """A plain filter on a visibility column of the row itself, with no subquery."""
    if _SUBQUERY_RE.search(expr):
        return False
    columns = {c.name for c in table.columns}
    return any(word.lower() in columns for word in re.findall(r"\b\w+\b", expr) if _ROW_FLAG_RE.fullmatch(word))


def _loosened_policies(sql: SqlModel) -> list[Finding]:
    order = {rel: index for index, rel in enumerate(sql.files)}
    # VS-RLS-002 already reports a policy that is not owner-scoped, at the policy's own
    # line. A second finding there would repeat it, so this rule covers what it misses.
    reported = {(f.primary.file, f.primary.line) for f in checks.check_rls(sql, {}) if f.rule_id == "VS-RLS-002"}
    dropped = {id(d.policy): d for d in sql.dropped_policies}
    history = list(sql.policies) + [d.policy for d in sql.dropped_policies]
    findings: list[Finding] = []
    for later in sql.policies:
        table = sql.table(later.table, later.schema)
        if table is None or table.schema != "public" or not table.rls_enabled or not table.is_owned():
            continue
        if not _client_policy(later) or PUBLIC_INTENT_RE.search(later.name):
            continue
        if (later.file, later.line) in reported:
            continue
        # A permissive deny-all policy (USING (false)) adds no rows, so it cannot loosen anything.
        weak = [
            (label, expr)
            for label, expr in _policy_exprs(later)
            if not _scoped(sql, expr) and not (expr and _DENY_ALL_RE.fullmatch(expr.strip()))
        ]
        if not weak and all(expr and _DENY_ALL_RE.fullmatch(expr.strip()) for _, expr in _policy_exprs(later)):
            continue
        foreign = None
        if not weak:
            foreign = _foreign_scope(sql, table, (later.check if later.command == "insert" else later.using) or "")
            if foreign is None:
                continue
        earlier = [
            p
            for p in history
            if p is not later
            and (p.schema, p.table) == (later.schema, later.table)
            and _client_policy(p)
            and _overlap(p.command, later.command)
            and order.get(p.file, -1) < order.get(later.file, -1)
            and all(_scoped(sql, expr) for _, expr in _policy_exprs(p))
        ]
        if not earlier:
            continue
        # Prefer the scoped policy that was dropped (the regression), then the most recent.
        earlier.sort(key=lambda p: (id(p) not in dropped, -order.get(p.file, -1), p.line))
        before = earlier[0]
        drop = dropped.get(id(before))
        flag = foreign is None and all(expr is not None and _row_flag(table, expr) for _, expr in weak)
        if flag and drop is None:
            continue  # an extra "published rows are readable" policy beside the owner's own
        findings.append(
            _rls005(
                table,
                later,
                before,
                [Location(drop.file, drop.line, f"drop policy {before.name}")] if drop else [],
                weak,
                foreign,
                flag,
            )
        )
    return findings


def _flat(expr: str | None) -> str:
    return " ".join((expr or "").split()).replace("( ", "(").replace(" )", ")")


def _rls005(
    table: Table,
    later: Policy,
    before: Policy,
    drop: list[Location],
    weak: list[tuple[str, str | None]],
    foreign: str | None,
    flag: bool,
) -> Finding:
    scope = " / ".join(f"{label} ({_flat(expr)})" for label, expr in _policy_exprs(before))
    evidence = [
        f'{before.file}:{before.line} policy "{before.name}" on {table.qualified} for '
        f"{before.command.upper()} scoped rows to the caller: {scope}.",
    ]
    if drop:
        evidence.append(f'{drop[0]} drops policy "{before.name}".')
    else:
        evidence.append(f'Policy "{before.name}" still exists, but permissive policies are OR-ed together.')
    target = f'{later.file}:{later.line} policy "{later.name}" for {later.command.upper()} to {", ".join(later.roles)}'
    if foreign:
        evidence.append(
            f"{target} only checks that the caller matches some row of another table "
            f"(exists ({foreign})). The subquery is never tied to this row, so any such caller "
            "passes for every row."
        )
        title = f'Policy "{later.name}" on `{table.name}` checks the caller against the wrong rows'
    else:
        shown = ", ".join(f"{label} ({_flat(expr) if expr is not None else 'missing'})" for label, expr in weak)
        evidence.append(f"{target}: {shown} never references the caller.")
        title = f'Later migration opens `{table.name}`: policy "{later.name}" has no caller check'
    owner_cols = table.owner_columns() + table.tenant_columns()
    evidence.append(f"Table {table.qualified} has ownership column(s): {', '.join(owner_cols)}.")
    return make(
        "VS-RLS-005",
        [
            Location(later.file, later.line, f"policy {later.name}"),
            Location(before.file, before.line, f"earlier policy {before.name}"),
            *drop,
        ],
        evidence,
        classification="Likely",
        confidence="medium" if foreign or flag else "high",
        severity="medium" if flag else None,
        preconditions=[
            "The rows are private to their owner or tenant, as the earlier policy implied.",
            "Rows with that visibility value are not meant to be readable by everyone."
            if flag
            else f"The caller holds a session for role(s): {', '.join(later.roles)}.",
        ],
        title=title,
    )


# -- VS-AUTH-003 (SQL side) ---------------------------------------------------------


def _meta_keys(text: str) -> set[str]:
    return {k.lower() for k in _META_KEY_RE.findall(text)} | {k.lower() for k in _META_PATH_RE.findall(text)}


def _role_like(name: str) -> bool:
    return bool(
        PRIVILEGE_COLUMN_RE.fullmatch(name)
        or _ROLE_KEY_RE.fullmatch(name)
        or STATUS_COLUMN_RE.fullmatch(name)
        or name.lower() in TENANT_COLUMNS
        or BILLING_COLUMN_RE.fullmatch(name)
    )


def _decides_on_metadata(func: Function) -> bool:
    """The function's result or control flow depends on a role-like user_metadata key."""
    hits = [m for m in _META_KEY_RE.finditer(func.body) if _role_like(m.group(1))]
    hits += [m for m in _META_PATH_RE.finditer(func.body) if _role_like(m.group(1))]
    if not hits:
        return False
    if func.returns in {"bool", "boolean"}:
        return True
    for m in hits:
        if _COMPARE_AFTER_RE.match(func.body, m.end()):
            return True
        if _CONDITION_BEFORE_RE.search(func.body[max(0, m.start() - 80) : m.start()]):
            return True
    return False


def _metadata_helper(sql: SqlModel, expr: str, depth: int = 0) -> Function | None:
    """A function called by ``expr`` (directly or one level down) whose body reads user metadata."""
    for name in sorted({n.lower() for n in re.findall(r"(?:\w+\.)?(\w+)\s*\(", expr)}):
        func = sql.functions.get(name)
        if func is None or func.returns == "trigger":
            continue
        if _USER_META_RE.search(func.body):
            return func
        if depth < 1:
            nested = _metadata_helper(sql, func.body, depth + 1)
            if nested:
                return nested
    return None


def _safe_literals(chunk: str) -> bool:
    literals = re.findall(r"'([^']*)'", chunk)
    return bool(literals) and not any(_PRIVILEGED_VALUE_RE.search(lit) for lit in literals)


def _restricted(value: str, body: str, key: str | None) -> bool:
    """True when the copied metadata value is limited to an allowlist of non-privileged values."""
    lists = re.findall(r"\bin\s*\(([^()]*)\)", value, re.I)
    if re.search(r"\bcase\b", value, re.I) and lists and all(_safe_literals(chunk) for chunk in lists):
        return True
    if key:
        guard = re.search(
            rf"\bif\b[^;]*?'{re.escape(key)}'\s*\)*\s*(?:::\s*\w+\s*)?\)*\s*not\s+in\s*\(([^()]*)\)"
            r"[^;]*?\bthen\s+raise\b",
            body,
            re.I | re.S,
        )
        if guard:
            return _safe_literals(guard.group(1))
    return False


def _assignments(body: str) -> list[tuple[str, str]]:
    """(column, value) pairs written by INSERT ... VALUES / SELECT and UPDATE ... SET in a body."""
    pairs: list[tuple[str, str]] = []
    for m in _INSERT_RE.finditer(body):
        cols_end = match_bracket(body, m.end() - 1)
        if cols_end == -1:
            continue
        columns = [c.strip().strip('"').lower() for c in split_top_level(body[m.end() : cols_end])]
        rest = body[cols_end + 1 :]
        values_m = re.match(r"\s*values\s*\(", rest, re.I)
        values: list[str] = []
        if values_m:
            start = cols_end + values_m.end()
            end = match_bracket(body, start)
            values = split_top_level(body[start + 1 : end]) if end != -1 else []
        else:
            select_m = re.match(r"\s*select\b(.*?)(?:\bfrom\b|;|$)", rest, re.I | re.S)
            values = split_top_level(select_m.group(1)) if select_m else []
        pairs += list(zip(columns, values, strict=False))
    for m in _SET_RE.finditer(body):
        stmt_end = body.find(";", m.end())
        clause = body[m.end() : stmt_end if stmt_end != -1 else len(body)]
        clause = re.split(r"\bwhere\b|\breturning\b|\bfrom\b", clause, flags=re.I)[0]
        for part in split_top_level(clause):
            column, eq, value = part.partition("=")
            if eq:
                pairs.append((column.strip().strip('"').split(".")[-1].lower(), value))
    return pairs


def _copied_roles(func: Function) -> list[tuple[str, str]]:
    """(column, metadata key) pairs a trigger copies from user metadata into a role-like column."""
    found: list[tuple[str, str]] = []
    for column, value in _assignments(func.body):
        if not _USER_META_RE.search(value):
            continue
        keys = sorted(_meta_keys(value))
        key = keys[0] if keys else None
        if not (PRIVILEGE_COLUMN_RE.fullmatch(column) or (_role_like(column) and key and _role_like(key))):
            continue
        if not _restricted(value, func.body, key):
            found.append((column, key or "user_metadata"))
    return found


def _policy_finding(policy: Policy, expr: str) -> Finding:
    keys = sorted(_meta_keys(expr))
    return make(
        "VS-AUTH-003",
        [Location(policy.file, policy.line, f"policy {policy.name}")],
        [
            f'Policy "{policy.name}" on {policy.schema}.{policy.table} for {policy.command.upper()} '
            f"decides access from user-editable metadata: {_flat(expr)}.",
            "user_metadata (raw_user_meta_data in auth.users) is set by the user at sign-up or with "
            "supabase.auth.updateUser" + (f"; this policy reads {', '.join(repr(k) for k in keys)}." if keys else "."),
        ],
        classification="Likely",
        confidence="high",
        preconditions=["Sign-up or supabase.auth.updateUser is available to users (the default)."],
        title=f'Policy "{policy.name}" trusts user_metadata',
    )


def _trigger_finding(func: Function, column: str, key: str) -> Finding:
    return make(
        "VS-AUTH-003",
        [Location(func.file, func.line, f"function {func.name}")],
        [
            f"Trigger function `{func.name}` copies user metadata ('{key}') into the `{column}` column "
            "without limiting it to an allowlist of safe values.",
            "The user picks that value at sign-up (`supabase.auth.signUp({ options: { data } })`).",
        ],
        classification="Likely",
        confidence="high" if PRIVILEGE_COLUMN_RE.fullmatch(column) else "medium",
        preconditions=[
            "Public sign-up is enabled and the trigger runs when a user is created.",
            f"The `{column}` column is used to grant access.",
        ],
        title=f"Sign-up trigger lets users choose their own `{column}`",
    )


def _function_finding(func: Function, callers: list[Policy]) -> Finding:
    evidence = [
        f"`{func.name}()` at {func.file}:{func.line} decides access from user-editable metadata "
        f"({', '.join(sorted(_meta_keys(func.body))) or 'user_metadata'}).",
    ]
    if callers:
        evidence.append("Policies that call it: " + ", ".join(f'"{p.name}" ({p.file}:{p.line})' for p in callers) + ".")
    if func.security_definer:
        evidence.append("It is SECURITY DEFINER.")
    return make(
        "VS-AUTH-003",
        [
            Location(func.file, func.line, f"function {func.name}"),
            *(Location(p.file, p.line, f"policy {p.name}") for p in callers[:3]),
        ],
        evidence,
        classification="Likely",
        confidence="high" if callers else "medium",
        preconditions=["Sign-up or supabase.auth.updateUser is available to users (the default)."],
        title=f"`{func.name}()` trusts user_metadata",
    )


def _metadata_roles(sql: SqlModel) -> list[Finding]:
    findings: list[Finding] = []
    helper_callers: dict[str, list[Policy]] = {}
    for policy in sql.policies:
        if not set(policy.roles) & _CLIENT_ROLES:
            continue
        expr = " ".join(e for e in (policy.using, policy.check) if e)
        if _USER_META_RE.search(expr):
            findings.append(_policy_finding(policy, expr))
            continue
        helper = _metadata_helper(sql, expr)
        # A policy uses the helper's result to grant access, so a role-like key is enough.
        if helper and (helper.returns in {"bool", "boolean"} or any(_role_like(k) for k in _meta_keys(helper.body))):
            helper_callers.setdefault(helper.name, []).append(policy)

    for func in sql.functions.values():
        if func.returns == "trigger":
            copied = _copied_roles(func)
            if copied:
                findings.append(_trigger_finding(func, *copied[0]))
            continue
        callers = helper_callers.get(func.name, [])
        if callers or (func.security_definer and _decides_on_metadata(func)):
            findings.append(_function_finding(func, callers))
    return findings
