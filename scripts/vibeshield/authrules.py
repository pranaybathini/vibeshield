"""Authentication checks on code: user-editable metadata roles and optional secret checks.

VS-AUTH-003 (code side): a role or permission read from ``user_metadata`` decides
what a server path does (redirect, throw, 401/403, or a privileged write). Users
can set ``user_metadata`` themselves with ``supabase.auth.updateUser``.

VS-AUTH-004: a cron/webhook/internal secret is compared with a request header
only when the header is present, so a request without the header passes.

Both checks work on comment-stripped text (``SourceFile.text``) and favour
precision: shapes they do not understand are skipped, not reported.
"""

from __future__ import annotations

import re
from collections.abc import Callable
from dataclasses import dataclass

from vibeshield.checks import make
from vibeshield.flow import AUTH_VERIFIED_RE, Flow, iter_assignments
from vibeshield.jsmodel import FunctionDef, Project, SourceFile
from vibeshield.model import Finding, Location
from vibeshield.textutil import match_bracket, split_top_level, statement_end

_SERVER_KINDS = {"route", "action", "pages-api", "middleware", "server-component", "edge-function"}
_HANDLER_KINDS = {"route", "pages-api", "edge-function", "middleware"}
_SERVER_IMPORT_RE = re.compile(r"from\s+['\"](?:next/headers|server-only|[^'\"]*supabase/server)['\"]")
_RETURN_RE = re.compile(r"(?<![\w$.])return\s+([^;\n]+)")


# -- Shared statement helpers -------------------------------------------------------


@dataclass(frozen=True)
class IfStmt:
    """An ``if`` statement inside a function body (offsets relative to that body)."""

    start: int
    cond: str
    cond_start: int
    then: str
    then_start: int
    else_: str


def _branch(body: str, i: int) -> tuple[str, int, int]:
    """The statement or block starting at ``i``: (text, text start, end offset)."""
    n = len(body)
    while i < n and body[i].isspace():
        i += 1
    if i < n and body[i] == "{":
        end = match_bracket(body, i, "{", "}")
        if end == -1:
            return "", i, n
        return body[i + 1 : end], i + 1, end + 1
    end = statement_end(body, i)
    return body[i:end], i, end


def iter_ifs(body: str) -> list[IfStmt]:
    found: list[IfStmt] = []
    for m in re.finditer(r"(?<![\w$.])if\s*\(", body):
        open_paren = m.end() - 1
        close = match_bracket(body, open_paren)
        if close == -1:
            continue
        then, then_start, after = _branch(body, close + 1)
        else_ = ""
        tail = re.match(r"\s*;?\s*else\b", body[after:])
        if tail:
            else_, _, _ = _branch(body, after + tail.end())
        found.append(IfStmt(m.start(), body[open_paren + 1 : close], open_paren + 1, then, then_start, else_))
    return found


def _unwrap(expr: str) -> str:
    expr = expr.strip()
    while expr.startswith("(") and match_bracket(expr, 0) == len(expr) - 1:
        expr = expr[1:-1].strip()
    return expr


def split_logical(expr: str) -> tuple[str, list[str]]:
    """Split on top-level ``&&`` or ``||``: (operator, terms).

    The operator is "" for a single term and "mixed" when both appear.
    """
    expr = _unwrap(expr)
    terms: list[str] = []
    ops: set[str] = set()
    depth = 0
    last = 0
    i = 0
    while i < len(expr):
        ch = expr[i]
        if ch in "([{":
            depth += 1
        elif ch in ")]}":
            depth = max(depth - 1, 0)
        elif depth == 0 and expr.startswith(("&&", "||"), i):
            ops.add(expr[i : i + 2])
            terms.append(expr[last:i])
            i += 2
            last = i
            continue
        i += 1
    terms.append(expr[last:])
    cleaned = [_unwrap(t) for t in terms if t.strip()]
    if not ops:
        return "", cleaned
    if len(ops) > 1:
        return "mixed", cleaned
    return ops.pop(), cleaned


def _offset_of(haystack: str, needle: str, base: int) -> int:
    found = haystack.find(needle)
    return base + (found if found != -1 else 0)


def _line(sf: SourceFile, fn: FunctionDef, offset: int) -> int:
    return sf.lines.line_of(fn.body_offset + offset)


def _snippet(sf: SourceFile, line: int) -> str:
    text = sf.lines.text_of(line)
    return text if len(text) <= 140 else text[:137] + "..."


def _entry_for(project: Project, flows: list[Flow], fn: FunctionDef) -> FunctionDef | None:
    """A server entry point that reaches ``fn``: from the traced flows, else a direct caller."""
    for flow in flows:
        if flow.entry.key != fn.key and any(f.key == fn.key for f in flow.functions):
            return flow.entry
    # The tracer does not descend into helpers that create a Supabase client (requireAdmin() and the like).
    for flow in flows:
        entry = flow.entry
        sf = project.files[entry.file]
        for m in re.finditer(r"(?<![\w$.])(\w+)\s*\(", entry.body):
            if m.group(1) == fn.name or sf.imports.get(m.group(1), ("", ""))[1] == fn.name:
                target = project.resolve_function(sf, m.group(1))
                if target is not None and target.key == fn.key:
                    return entry
    return None


def _refs(expr: str, names: set[str]) -> bool:
    return any(re.search(rf"(?<![\w$.]){re.escape(n)}\b", expr) for n in names)


# -- VS-AUTH-004: secret check skipped when the header is missing --------------------

_CRED_NAME = r"authorization|x-[\w-]*(?:secret|token|key|auth)[\w-]*|api-?key"
_HEADER_SOURCE_RE = re.compile(
    rf"headers(?:\(\s*\)\s*\)?)?\s*\.get\(\s*['\"`](?:{_CRED_NAME})['\"`]\s*\)|"
    rf"headers\s*\[\s*['\"](?:{_CRED_NAME})['\"]\s*\]|headers\s*\??\.\s*authorization\b|"
    r"searchParams\.get\(\s*['\"](?:secret|token|key|api_?key|apiKey|cron_?secret|cronSecret)['\"]\s*\)|"
    r"\bquery\s*(?:\??\.\s*|\[\s*['\"])(?:secret|token|key|api_?key|apiKey|cron_?secret|cronSecret)\b",
    re.I,
)
_ENV_SECRET_RE = re.compile(
    r"(?:process\.env\.|process\.env\[\s*['\"]|Deno\.env\.get\(\s*['\"]|(?<![\w$.])env\.)"
    r"(?P<name>[A-Z0-9_]*(?:SECRET|TOKEN|KEY|PASSWORD)[A-Z0-9_]*)"
)
_PUBLIC_ENV_NAME_RE = re.compile(r"ANON|PUBLISHABLE|PUBLIC|_URL$")
_CMP_OP_RE = re.compile(r"[!=]==?|&&|\|\|")
_REJECT_RE = re.compile(r"\b40[13]\b|unauthori[sz]ed|forbidden|\bthrow\b|return\s+false\b", re.I)
_NON_EMPTY_DEFAULT_RE = re.compile(r"\?\?\s*['\"`][^'\"`]+['\"`]")


def _env_secret_refs(expr: str) -> list[str]:
    return [m.group("name") for m in _ENV_SECRET_RE.finditer(expr) if not _PUBLIC_ENV_NAME_RE.search(m.group("name"))]


@dataclass
class _SecretScope:
    headers: set[str]
    secrets: set[str]

    def is_header(self, expr: str) -> bool:
        return bool(_HEADER_SOURCE_RE.search(expr)) or _refs(expr, self.headers)

    def is_secret(self, expr: str) -> bool:
        return bool(_env_secret_refs(expr)) or _refs(expr, self.secrets)

    def header_operand(self, expr: str) -> bool:
        """A header value (no comparison), possibly with a cheap transform."""
        expr = _unwrap(expr)
        return self.is_header(expr) and not self.is_secret(expr) and not _CMP_OP_RE.search(expr)

    def header_subject(self, expr: str) -> bool:
        """Something whose truthiness is "the header was sent" (null-safe)."""
        expr = _unwrap(expr)
        if not self.header_operand(expr):
            return False
        if expr in self.headers or _HEADER_SOURCE_RE.fullmatch(expr):
            return True
        # `h?.replace(...)` is undefined when the header is missing; `h.replace(...)` throws instead.
        return "?." in expr

    def secret_operand(self, expr: str) -> bool:
        expr = _unwrap(expr)
        return self.is_secret(expr) and not self.is_header(expr) and not _CMP_OP_RE.search(expr)

    def secret_names(self, expr: str) -> set[str]:
        return set(_env_secret_refs(expr)) | {n for n in self.secrets if _refs(expr, {n})}


_PRESENCE_FORMS = (
    r"!!\s*(?P<x>.+)",
    r"(?P<x>.+?)\s*!==?\s*(?:null|undefined)",
    r"(?:null|undefined)\s*!==?\s*(?P<x>.+)",
    r"typeof\s+(?P<x>.+?)\s*===?\s*['\"]string['\"]",
    r"Boolean\(\s*(?P<x>.+)\s*\)",
    r"(?P<x>.+?\?)\.\s*length(?:\s*>\s*0)?",
    r"(?P<x>[^!=<>&|]+)",
)
_ABSENCE_FORMS = (
    r"!\s*(?P<x>[^=].*)",
    r"(?P<x>.+?)\s*===?\s*(?:null|undefined|''|\"\")",
    r"typeof\s+(?P<x>.+?)\s*!==?\s*['\"]string['\"]",
)


def _subject(term: str, forms: tuple[str, ...]) -> str | None:
    term = _unwrap(term)
    for form in forms:
        m = re.fullmatch(form, term, re.S)
        if m:
            return _unwrap(m.group("x").rstrip("?"))
    return None


def _is_presence(term: str, test: Callable[[str], bool]) -> bool:
    subject = _subject(term, _PRESENCE_FORMS)
    return subject is not None and test(subject)


def _is_absence(term: str, test: Callable[[str], bool]) -> bool:
    subject = _subject(term, _ABSENCE_FORMS)
    return subject is not None and test(subject)


def _comparison(term: str, scope: _SecretScope, ops: tuple[str, ...]) -> bool:
    """``header <op> secret`` in either order."""
    m = re.fullmatch(r"(?P<a>.+?)\s*(?P<op>!==|===|!=|==)\s*(?P<b>.+)", _unwrap(term), re.S)
    if not m or m.group("op") not in ops:
        return False
    a, b = m.group("a"), m.group("b")
    return (scope.header_operand(a) and scope.secret_operand(b)) or (
        scope.header_operand(b) and scope.secret_operand(a)
    )


def _neq(term: str, scope: _SecretScope) -> bool:
    return _comparison(term, scope, ("!==", "!="))


def _eq(term: str, scope: _SecretScope) -> bool:
    return _comparison(term, scope, ("===", "=="))


def _module_secret_vars(sf: SourceFile) -> set[str]:
    names: set[str] = set()
    for asg in iter_assignments(sf.text):
        rhs = asg.rhs.strip()
        lhs = asg.lhs.strip()
        if lhs.startswith("{") and re.fullmatch(r"process\.env|Deno\.env\.toObject\(\s*\)", rhs):
            for item in split_top_level(lhs.strip("{} ")):
                key, _, alias = item.partition(":")
                if _env_secret_refs(f"process.env.{key.strip()}"):
                    names.add((alias or key).split("=")[0].strip())
            continue
        if lhs.startswith(("{", "[")) or _CMP_OP_RE.search(rhs):
            continue
        if _env_secret_refs(rhs) and not _HEADER_SOURCE_RE.search(rhs):
            names.add(lhs)
    return names


def _header_vars(body: str, secrets: set[str]) -> set[str]:
    names: set[str] = set()
    for asg in sorted(iter_assignments(body), key=lambda a: a.start):
        lhs, rhs = asg.lhs.strip(), asg.rhs
        if lhs.startswith(("{", "[")) or _CMP_OP_RE.search(rhs) or _NON_EMPTY_DEFAULT_RE.search(rhs):
            continue
        if _env_secret_refs(rhs) or _refs(rhs, secrets):
            continue
        if _HEADER_SOURCE_RE.search(rhs) or _refs(rhs, names):
            names.add(lhs)
    return names


def _secret_required(sf: SourceFile, names: set[str]) -> bool:
    """The secret is tested for absence somewhere in the file (e.g. a start-up throw)."""
    for name in names:
        bare = re.escape(name)
        pattern = (
            rf"(?<![\w$])!\s*\(?\s*(?:[\w$]+\??\.)*{bare}\b(?!\s*\()|"
            rf"(?<![\w$])!\s*\(?\s*Deno\.env\.get\(\s*['\"]{bare}['\"]|"
            rf"(?<![\w$.]){bare}\s*\?\?\s*(?:throw|\w+\()"
        )
        if re.search(pattern, sf.text):
            return True
    return False


@dataclass
class _SecretHit:
    file: str
    line: int
    shape: str
    optional_secret: bool


def _scan_secret_checks(sf: SourceFile, fn: FunctionDef, module_secrets: set[str]) -> list[_SecretHit]:
    body = fn.body
    scope = _SecretScope(_header_vars(body, module_secrets), module_secrets)
    if not (scope.headers or _HEADER_SOURCE_RE.search(body)):
        return []
    if not (_env_secret_refs(body) or _refs(body, module_secrets)):
        return []
    ifs = iter_ifs(body)
    hits: list[_SecretHit] = []
    nested: set[int] = set()
    strict = False

    def hit(term: str, base_text: str, base: int, shape: str, optional_secret: bool) -> None:
        line = _line(sf, fn, _offset_of(base_text, term, base))
        hits.append(_SecretHit(sf.rel, line, shape, optional_secret))

    # Nested form: `if (h) { if (h !== secret) return 401 }`, also with an optional secret.
    for stmt in ifs:
        op, terms = split_logical(stmt.cond)
        if op not in ("", "&&") or stmt.else_.strip():
            continue
        header_gate = all(_is_presence(t, scope.header_subject) for t in terms)
        secret_gate = not header_gate and all(_is_presence(t, scope.secret_operand) for t in terms)
        if not (header_gate or secret_gate):
            continue
        gate_names: set[str] = set()
        for t in terms:
            gate_names |= scope.secret_names(t)
        for inner in iter_ifs(stmt.then):
            inner_op, inner_terms = split_logical(inner.cond)
            if inner_op not in ("", "||") or not _REJECT_RE.search(inner.then):
                continue
            cmp = next((t for t in inner_terms if _neq(t, scope)), None)
            if cmp is None:
                continue
            if secret_gate and not (gate_names & scope.secret_names(cmp)):
                continue
            nested.add(stmt.then_start + inner.start)
            if header_gate and any(_is_absence(t, scope.header_subject) for t in inner_terms):
                continue
            hit(cmp, inner.cond, stmt.then_start + inner.cond_start, "nested", secret_gate)

    for stmt in ifs:
        if stmt.start in nested:
            continue
        op, terms = split_logical(stmt.cond)
        rejects = bool(_REJECT_RE.search(stmt.then))
        if op == "&&" and rejects:
            cmp = next((t for t in terms if _neq(t, scope)), None)
            if cmp is not None:
                if any(_is_presence(t, scope.header_subject) for t in terms):
                    hit(cmp, stmt.cond, stmt.cond_start, "guard", False)
                    continue
                names = scope.secret_names(cmp)
                if any(_is_presence(t, scope.secret_operand) and scope.secret_names(t) & names for t in terms):
                    hit(cmp, stmt.cond, stmt.cond_start, "guard", True)
                    continue
        if op == "||" and not rejects:
            cmp = next((t for t in terms if _eq(t, scope)), None)
            if cmp is not None:
                if any(_is_absence(t, scope.header_subject) for t in terms):
                    hit(cmp, stmt.cond, stmt.cond_start, "inverted", False)
                    continue
                names = scope.secret_names(cmp)
                if any(_is_absence(t, scope.secret_operand) and scope.secret_names(t) & names for t in terms):
                    hit(cmp, stmt.cond, stmt.cond_start, "inverted", True)
                    continue
        # Anything else that rejects on a plain comparison or on a missing header is a strict check.
        if rejects and op in ("", "||") and any(_neq(t, scope) or _is_absence(t, scope.header_subject) for t in terms):
            strict = True

    # `return !h || h === secret` / `const ok = !h || h === secret`.
    exprs = [(a.rhs, a.start + body[a.start :].find(a.rhs)) for a in iter_assignments(body)]
    exprs += [(m.group(1), m.start(1)) for m in _RETURN_RE.finditer(body)]
    for expr, start in exprs:
        op, terms = split_logical(expr)
        if op != "||":
            continue
        cmp = next((t for t in terms if _eq(t, scope)), None)
        if cmp is not None and any(_is_absence(t, scope.header_subject) for t in terms):
            hit(cmp, expr, start, "inverted", False)

    if not hits:
        return []
    # A separate strict check, or a verified user sign-in on the same path, covers the missing header.
    if strict or AUTH_VERIFIED_RE.search(body):
        hits = [h for h in hits if h.optional_secret]
    required = _secret_required(sf, module_secrets | set(_env_secret_refs(body)))
    return [h for h in hits if not (h.optional_secret and required)]


def _secret_check_functions(project: Project, flows: list[Flow]) -> list[FunctionDef]:
    functions: dict[str, FunctionDef] = {}
    for sf in project.files.values():
        if sf.kind in _HANDLER_KINDS:
            for fn in sf.functions:
                functions.setdefault(fn.key, fn)
    for flow in flows:
        if project.files[flow.entry.file].kind not in _HANDLER_KINDS:
            continue
        for fn in flow.functions:
            functions.setdefault(fn.key, fn)
    return list(functions.values())


_SHAPES = {
    "guard": "rejects only when the header is present and wrong",
    "nested": "compares the value only inside `if (header)`",
    "inverted": "lets the request through when the header is missing or correct",
}


def _optional_secret_check_findings(project: Project, flows: list[Flow]) -> list[Finding]:
    findings: list[Finding] = []
    seen: set[tuple[str, int]] = set()
    secrets_cache: dict[str, set[str]] = {}
    for fn in _secret_check_functions(project, flows):
        sf = project.files[fn.file]
        if sf.is_client:
            continue
        if sf.rel not in secrets_cache:
            secrets_cache[sf.rel] = _module_secret_vars(sf)
        for h in _scan_secret_checks(sf, fn, secrets_cache[sf.rel]):
            if (h.file, h.line) in seen:
                continue
            seen.add((h.file, h.line))
            locations = [Location(h.file, h.line, "secret comparison")]
            entry = fn if sf.kind in _HANDLER_KINDS and fn.exported else _entry_for(project, flows, fn)
            if entry is not None and entry.key != fn.key:
                locations.append(Location(entry.file, entry.line, f"entry point {entry.name}"))
            code = _snippet(sf, h.line)
            if h.optional_secret:
                evidence = [
                    f"{h.file}:{h.line} `{code}` compares the request with the secret only when the "
                    "secret environment variable is set.",
                    "Nothing in the file requires the variable, so a deployment where it is missing "
                    "(a new environment, a preview, a renamed variable) accepts every request.",
                ]
                preconditions = ["The secret environment variable is unset in at least one deployed environment."]
            else:
                evidence = [
                    f"{h.file}:{h.line} `{code}` {_SHAPES[h.shape]}.",
                    "A request without the header skips the comparison and carries on.",
                    "No other check in the handler rejects a missing header, and no user sign-in is verified there.",
                ]
                preconditions = ["The route or function is deployed and reachable over HTTP."]
            findings.append(
                make(
                    "VS-AUTH-004",
                    locations,
                    evidence,
                    classification="Likely",
                    confidence="medium" if h.optional_secret else "high",
                    severity="medium" if h.optional_secret else None,
                    preconditions=preconditions,
                    title="Secret check skipped when the secret is not configured" if h.optional_secret else None,
                )
            )
    return findings


# -- VS-AUTH-003: roles read from user_metadata --------------------------------------

_VALUE_KEYS = (
    r"role|roles|user_?role|userRole|account_?type|accountType|access_?level|accessLevel|"
    r"permissions?|plan|tier|subscription_?tier|subscriptionTier|membership"
)
_BOOL_KEYS = (
    r"is_?admin|isAdmin|admin|is_?staff|isStaff|staff|is_?super_?admin|isSuperAdmin|super_?user|"
    r"is_?super_?user|is_?moderator|isModerator|moderator|is_?teacher|isTeacher|is_?owner|isOwner|"
    r"is_?pro|isPro|is_?premium|isPremium"
)
_ROLE_KEY_RE = re.compile(rf"(?:{_VALUE_KEYS}|{_BOOL_KEYS})")
_BOOL_KEY_RE = re.compile(_BOOL_KEYS)
_META_OBJ = r"(?:(?<![\w$])user_metadata\b|\[\s*['\"]user_metadata['\"]\s*\])"
_META_READ_RE = re.compile(
    rf"{_META_OBJ}\s*(?:\?\.\s*|\.\s*)(?P<k1>\w+)\b|{_META_OBJ}\s*(?:\?\.)?\s*\[\s*['\"](?P<k2>\w+)['\"]\s*\]"
)
_META_DESTRUCTURE_RE = re.compile(r"(?<![\w$])user_metadata\s*:\s*(\{[^{}]*\}|\w+)")
_DECISION_RE = re.compile(r"[!=]==?|\.includes\s*\(|\.some\s*\(|\.indexOf\s*\(")
_GATE_REJECT_RE = re.compile(
    r"\bredirect\s*\(|\bnotFound\s*\(|\bthrow\b|\b40[13]\b|unauthori[sz]ed|forbidden|return\s+null\b|"
    r"NextResponse\.redirect|NextResponse\.rewrite",
    re.I,
)
_HARD_REJECT_RE = re.compile(r"\bthrow\b|\b40[13]\b|unauthori[sz]ed|forbidden", re.I)
_PRIVILEGED_RE = re.compile(r"\.(?:insert|update|upsert|delete)\s*\(|\.auth\.admin\.|\.rpc\s*\(")
_BOOL_HELPER_NAME_RE = re.compile(r"^(?:is|can|has|require|check|assert|ensure|verify)[A-Z_]")


@dataclass(frozen=True)
class _Origin:
    file: str
    line: int
    key: str


@dataclass(frozen=True)
class _RoleThing:
    origin: _Origin
    boolean: bool


def _role_reads(expr: str, meta_vars: set[str]) -> list[tuple[str, int]]:
    """Role-like keys read from user_metadata (or a variable holding it): (key, offset)."""
    found: list[tuple[str, int]] = []
    for m in _META_READ_RE.finditer(expr):
        key = m.group("k1") or m.group("k2") or ""
        if _ROLE_KEY_RE.fullmatch(key):
            found.append((key, m.start()))
    for name in meta_vars:
        pattern = (
            rf"(?<![\w$.]){re.escape(name)}\s*(?:\?\.\s*|\.\s*)(\w+)\b|"
            rf"(?<![\w$.]){re.escape(name)}\s*(?:\?\.)?\s*\[\s*['\"](\w+)['\"]\s*\]"
        )
        for m in re.finditer(pattern, expr):
            key = m.group(1) or m.group(2) or ""
            if _ROLE_KEY_RE.fullmatch(key):
                found.append((key, m.start()))
    return found


@dataclass
class _RoleScope:
    """Role-bearing names and reads visible inside one function."""

    sf: SourceFile
    fn: FunctionDef
    meta_vars: set[str]
    vars: dict[str, _RoleThing]
    helpers: dict[str, _RoleThing]

    def things_in(self, expr: str, base: int) -> list[_RoleThing]:
        found: list[_RoleThing] = []
        for key, start in _role_reads(expr, self.meta_vars):
            origin = _Origin(self.sf.rel, _line(self.sf, self.fn, base + start), key)
            found.append(_RoleThing(origin, bool(_BOOL_KEY_RE.fullmatch(key))))
        for name, thing in self.vars.items():
            if re.search(rf"(?<![\w$.'\"]){re.escape(name)}\b(?!\s*:)", expr):
                found.append(thing)
        for name, thing in self.helpers.items():
            if re.search(rf"(?<![\w$.]){re.escape(name)}\s*\(", expr):
                found.append(thing)
        return found

    def bind(self, name: str, key: str, line: int) -> None:
        if _ROLE_KEY_RE.fullmatch(key):
            self.vars[name] = _RoleThing(_Origin(self.sf.rel, line, key), bool(_BOOL_KEY_RE.fullmatch(key)))


def _is_meta_object(rhs: str, meta_vars: set[str]) -> bool:
    rhs = re.sub(r"\s*(?:\?\?|\|\|)\s*\{\s*\}\s*$", "", rhs.strip())
    rhs = re.sub(r"\s+as\s+[\w<>\[\],\s|]+$", "", rhs)
    return bool(re.search(rf"{_META_OBJ}\s*$", rhs)) or rhs in meta_vars


def _destructured_keys(pattern: str) -> list[tuple[str, str]]:
    """``{ a, b: c, d = 1 }`` -> [(a, a), (b, c), (d, d)]."""
    inner = pattern.strip()
    if inner.startswith("{") and inner.endswith("}"):
        inner = inner[1:-1]
    pairs: list[tuple[str, str]] = []
    for item in split_top_level(inner):
        if item.startswith("..."):
            continue
        key, _, alias = item.partition(":")
        key = key.split("=")[0].strip()
        alias = alias.split("=")[0].strip() if alias else key
        if re.fullmatch(r"\w+", key) and re.fullmatch(r"\w+", alias):
            pairs.append((key, alias))
    return pairs


def _role_scope(project: Project, sf: SourceFile, fn: FunctionDef, helpers: dict[str, _RoleThing]) -> _RoleScope:
    scope = _RoleScope(sf, fn, set(), {}, {})
    for m in re.finditer(r"(?<![\w$.])(\w+)\s*\(", fn.body):
        target = project.resolve_function(sf, m.group(1))
        if target is not None and target.key in helpers and target.key != fn.key:
            scope.helpers[m.group(1)] = helpers[target.key]
    for asg in sorted(iter_assignments(fn.body), key=lambda a: a.start):
        lhs, rhs = asg.lhs.strip(), asg.rhs
        line = _line(sf, fn, asg.start)
        if lhs.startswith("{"):
            # const { user_metadata: { role } } = user / const { user_metadata: meta } = user
            for nested in _META_DESTRUCTURE_RE.finditer(lhs):
                target_pattern = nested.group(1)
                if target_pattern.startswith("{"):
                    for key, alias in _destructured_keys(target_pattern):
                        scope.bind(alias, key, line)
                else:
                    scope.meta_vars.add(target_pattern)
            if re.search(r"(?<![\w$.:])user_metadata\s*[,}]", lhs):
                scope.meta_vars.add("user_metadata")
            # const { role } = user.user_metadata
            if _is_meta_object(rhs, scope.meta_vars):
                for key, alias in _destructured_keys(lhs):
                    scope.bind(alias, key, line)
            continue
        if lhs.startswith("["):
            continue
        if _is_meta_object(rhs, scope.meta_vars):
            scope.meta_vars.add(lhs)
            continue
        if re.search(r"\.from\s*\(|\.rpc\s*\(", rhs):
            continue
        rhs_start = asg.start + fn.body[asg.start :].find(rhs)
        things = scope.things_in(rhs, rhs_start)
        if not things:
            continue
        if "await" in rhs and not any(re.search(rf"\b{re.escape(n)}\s*\(", rhs) for n in scope.helpers):
            continue
        boolean = bool(_DECISION_RE.search(rhs)) or any(t.boolean for t in things)
        scope.vars[lhs] = _RoleThing(things[0].origin, boolean)
    return scope


def _metadata_helpers(project: Project) -> dict[str, _RoleThing]:
    """Functions that turn user_metadata into a role (or a role decision) and return it."""
    helpers: dict[str, _RoleThing] = {}
    for _ in range(2):  # a helper may call another helper
        for sf in project.files.values():
            if sf.is_client:
                continue
            for fn in sf.functions:
                if fn.key in helpers or "return" not in fn.body:
                    continue
                scope = _role_scope(project, sf, fn, helpers)
                for m in _RETURN_RE.finditer(fn.body):
                    expr = m.group(1)
                    things = scope.things_in(expr, m.start(1))
                    if not things:
                        continue
                    boolean = (
                        bool(_DECISION_RE.search(expr))
                        or any(t.boolean for t in things)
                        or bool(_BOOL_HELPER_NAME_RE.match(fn.name))
                    )
                    helpers[fn.key] = _RoleThing(things[0].origin, boolean)
                    break
                if fn.key in helpers:
                    continue
                for stmt in iter_ifs(fn.body):
                    things = scope.things_in(stmt.cond, stmt.cond_start)
                    if things and re.match(r"\s*return\s+(?:true|false)\b", stmt.then):
                        helpers[fn.key] = _RoleThing(things[0].origin, True)
                        break
    return helpers


def _server_side(sf: SourceFile, fn: FunctionDef, walked: set[str]) -> bool:
    if sf.is_client:
        return False
    if sf.kind in _SERVER_KINDS or fn.key in walked:
        return True
    if fn.name in {"getServerSideProps", "getStaticProps"}:
        return True
    return sf.server_only or bool(_SERVER_IMPORT_RE.search(sf.text))


@dataclass(frozen=True)
class _Gate:
    file: str
    line: int
    kind: str  # "reject" or "privileged"
    fn: FunctionDef


def _gates_in(scope: _RoleScope) -> list[tuple[_RoleThing, _Gate]]:
    found: list[tuple[_RoleThing, _Gate]] = []
    for stmt in iter_ifs(scope.fn.body):
        _, terms = split_logical(stmt.cond)
        role_terms: list[tuple[str, list[_RoleThing]]] = []
        for term in terms:
            things = scope.things_in(term, _offset_of(stmt.cond, term, stmt.cond_start))
            if things and (_DECISION_RE.search(term) or all(t.boolean for t in things)):
                role_terms.append((term, things))
        if not role_terms:
            continue
        negated = any("!" in term for term, _ in role_terms)
        kind = ""
        if negated:
            denies = bool(_GATE_REJECT_RE.search(stmt.then))
        else:
            denies = bool(_HARD_REJECT_RE.search(stmt.then) or _GATE_REJECT_RE.search(stmt.else_))
        if denies:
            kind = "reject"
        elif not negated and _PRIVILEGED_RE.search(stmt.then):
            kind = "privileged"
        if not kind:
            continue
        term, things = role_terms[0]
        line = _line(scope.sf, scope.fn, _offset_of(stmt.cond, term, stmt.cond_start))
        found.append((things[0], _Gate(scope.sf.rel, line, kind, scope.fn)))
    return found


def _metadata_role_findings(project: Project, flows: list[Flow]) -> list[Finding]:
    if not any("user_metadata" in sf.text for sf in project.files.values()):
        return []
    helpers = _metadata_helpers(project)
    walked = {fn.key for flow in flows for fn in flow.functions}
    by_origin: dict[_Origin, list[_Gate]] = {}
    for sf in project.files.values():
        for fn in sf.functions:
            if not _server_side(sf, fn, walked):
                continue
            scope = _role_scope(project, sf, fn, helpers)
            if not (scope.vars or scope.helpers or scope.meta_vars or "user_metadata" in fn.body):
                continue
            for thing, gate in _gates_in(scope):
                gates = by_origin.setdefault(thing.origin, [])
                if not any((g.file, g.line) == (gate.file, gate.line) for g in gates):
                    gates.append(gate)

    findings: list[Finding] = []
    for origin, gates in sorted(by_origin.items(), key=lambda item: (item[0].file, item[0].line)):
        origin_sf = project.files[origin.file]
        locations = [Location(origin.file, origin.line, f"reads `{origin.key}` from user_metadata")]
        evidence = [
            f"{origin.file}:{origin.line} `{_snippet(origin_sf, origin.line)}` reads `{origin.key}` from "
            "`user_metadata`, which any signed-in user can change with `supabase.auth.updateUser()`.",
        ]
        for gate in gates[:4]:
            gate_sf = project.files[gate.file]
            if (gate.file, gate.line) != (origin.file, origin.line):
                locations.append(Location(gate.file, gate.line, "server-side decision"))
            what = (
                "denies or redirects on it" if gate.kind == "reject" else "runs a privileged write only when it holds"
            )
            evidence.append(f"{gate.file}:{gate.line} `{_snippet(gate_sf, gate.line)}` {what} ({gate_sf.kind} code).")
            exported_entry = gate_sf.kind in _SERVER_KINDS and gate.fn.exported
            entry = gate.fn if exported_entry else _entry_for(project, flows, gate.fn)
            if entry is not None and entry.key != gate.fn.key:
                locations.append(Location(entry.file, entry.line, f"entry point {entry.name}"))
                evidence.append(f"{entry.file}:{entry.line} `{entry.name}()` relies on that check.")
        if len(gates) > 4:
            evidence.append(f"...and {len(gates) - 4} more server-side checks on the same field.")
        findings.append(
            make(
                "VS-AUTH-003",
                locations,
                evidence,
                classification="Likely",
                confidence="high" if any(g.kind == "reject" for g in gates) else "medium",
                preconditions=["The attacker has any account (sign-up is open, or they already have one)."],
            )
        )
    return findings


def check_auth_extras(project: Project, flows: list[Flow]) -> list[Finding]:
    """VS-AUTH-003 (code side) and VS-AUTH-004."""
    return _metadata_role_findings(project, flows) + _optional_secret_check_findings(project, flows)
