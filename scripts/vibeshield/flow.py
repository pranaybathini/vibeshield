"""Cross-file data-flow tracing for server entry points.

Starting from a route handler or server action, the tracer follows calls into
local helper modules, tracking which variables carry request input ("tainted"),
which carry the authenticated identity, which Supabase clients bypass RLS, and
which ownership checks happen along the way.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field

from vibeshield.jsmodel import FunctionDef, Project, SourceFile
from vibeshield.sqlmodel import OWNER_COLUMNS, TENANT_COLUMNS
from vibeshield.textutil import split_top_level, statement_end

SERVICE_KEY_RE = re.compile(r"SERVICE_ROLE|service_role|serviceRole|SUPABASE_SECRET_KEY|sb_secret_")
CLIENT_FACTORY_RE = re.compile(r"\bcreate(?:Server|Browser)?Client\s*\(")
AUTH_VERIFIED_RE = re.compile(
    r"\.auth\.getUser\s*\(|\.auth\.getClaims\s*\(|\bgetServerSession\s*\(|\bcurrentUser\s*\(|"
    r"\bauth\s*\(\s*\)"
)
AUTH_SESSION_RE = re.compile(r"\.auth\.getSession\s*\(")
SIGNATURE_RE = re.compile(
    r"constructEvent\s*\(|verifySignature|timingSafeEqual|verifyWebhook|"
    r"headers\.get\(\s*['\"][\w-]*signature|"
    # A shared secret from the environment compared with the request (cron and webhook callers).
    r"(?:!==?|===?)\s*`?(?:Bearer\s*)?(?:\$\s*\{?\s*)?(?:Deno\.env\.get\(\s*['\"]|process\.env\.)\w*(?:SECRET|TOKEN|SERVICE_ROLE)|"
    r"(?:Deno\.env\.get\(\s*['\"]|process\.env\.)\w*(?:SECRET|TOKEN)\w*['\"]?\s*\)?\s*(?:!==?|===?)",
    re.I,
)
_SECRET_ENV_ASSIGN_RE = re.compile(
    r"(?:const|let)\s+(\w+)\s*=\s*(?:Deno\.env\.get\(\s*['\"]|process\.env\.)\w*(?:SECRET|TOKEN|SERVICE_ROLE)",
    re.I,
)
SOURCE_RE = re.compile(
    r"searchParams|\.json\s*\(\s*\)|formData|\.formData\s*\(|req(?:uest)?\.query|"
    r"req(?:uest)?\.body|\bparams\b|\.nextUrl|req(?:uest)?\.url\b"
)
_ASSIGN_HEAD_RE = re.compile(r"(?:const|let|var)\s+(\{[^=;]*?\}|\[[^=;]*?\]|\w+)\s*(?::\s*[^=;]+?)?=(?!=|>)\s*")


@dataclass(frozen=True)
class Assignment:
    start: int
    lhs: str
    rhs: str


def iter_assignments(body: str) -> list[Assignment]:
    """Variable declarations in ``body``, with or without trailing semicolons."""
    found: list[Assignment] = []
    for m in _ASSIGN_HEAD_RE.finditer(body):
        end = statement_end(body, m.end())
        found.append(Assignment(m.start(), m.group(1), body[m.end() : end]))
    return found


_QUERY_RE = re.compile(r"\b(\w+)\s*(\(\s*\))?\s*\)?\s*\.from\(\s*['\"](\w+)['\"]\s*\)")
_FILTER_RE = re.compile(r"\.(eq|in|match|filter|contains)\(\s*['\"](\w+)['\"]\s*,\s*([^)]*)\)")
_CALL_RE = re.compile(r"(?<![.\w])(\w+)\s*\(")
_COMPARE_RE = re.compile(r"([\w.?\[\]'\"]+)\s*(!==|===|!=|==)\s*([\w.?\[\]'\"]+)")
_MUTATION_RE = re.compile(r"\.(insert|update|upsert|delete)\s*\(")
_ROLE_RE = re.compile(r"\brole\s*(!==|===|!=|==)\s*['\"](admin|owner|staff)['\"]|is_?admin\s*\(", re.I)
_KEYWORDS = {
    "if",
    "for",
    "while",
    "switch",
    "return",
    "await",
    "function",
    "catch",
    "typeof",
    "new",
    "throw",
    "async",
    "import",
    "require",
}


_MATCH_OBJECT_RE = re.compile(r"\.match\(\s*\{([^}]*)\}\s*\)")


def _match_object_filters(chain: str) -> list[tuple[str, str]]:
    """`.match({ id, user_id: uid })` filters as (column, expression) pairs."""
    pairs: list[tuple[str, str]] = []
    for m in _MATCH_OBJECT_RE.finditer(chain):
        for part in split_top_level(m.group(1)):
            key, _, value = part.partition(":")
            key = key.strip().strip("'\"")
            if re.fullmatch(r"\w+", key):
                pairs.append((key, value.strip() or key))
    return pairs


def lhs_names(lhs: str) -> list[str]:
    lhs = lhs.strip()
    if lhs[0] not in "{[":
        return [lhs]
    return re.findall(r"(\w+)\s*(?=[,}\]]|$)", lhs)


@dataclass
class Query:
    file: str
    line: int
    table: str
    admin: bool
    client: str
    mutation: bool
    filters: list[tuple[str, str]]
    tainted_filters: list[tuple[str, str]]
    identity_filters: list[tuple[str, str]]


@dataclass
class Flow:
    entry: FunctionDef
    queries: list[Query] = field(default_factory=list)
    verified_auth: list[tuple[str, int]] = field(default_factory=list)
    session_auth: list[tuple[str, int]] = field(default_factory=list)
    ownership_checks: list[tuple[str, int, str]] = field(default_factory=list)
    input_checks: list[tuple[str, int, str]] = field(default_factory=list)
    membership_checks: list[tuple[str, int, str]] = field(default_factory=list)
    role_checks: list[tuple[str, int, str]] = field(default_factory=list)
    signature_checks: list[tuple[str, int]] = field(default_factory=list)
    trail: list[tuple[str, int, str]] = field(default_factory=list)
    # Every function walked on the path, in walk order.
    functions: list[FunctionDef] = field(default_factory=list)
    # Request-controlled variable names per walked function (keyed by FunctionDef.key).
    tainted_by_function: dict[str, set[str]] = field(default_factory=dict)

    @property
    def authenticated(self) -> bool:
        return bool(self.verified_auth or self.session_auth)

    @property
    def tainted_vars(self) -> set[str]:
        """Every variable name that carried request input in any walked function."""
        names: set[str] = set()
        for found in self.tainted_by_function.values():
            names |= found
        return names


class Tracer:
    def __init__(self, project: Project, owned_tables: set[str] | None = None) -> None:
        self.project = project
        self.owned_tables = owned_tables or set()
        self._admin_cache: dict[str, bool] = {}

    # -- client classification -------------------------------------------------
    def is_admin_factory(self, fn: FunctionDef) -> bool:
        if fn.key not in self._admin_cache:
            self._admin_cache[fn.key] = bool(CLIENT_FACTORY_RE.search(fn.body) and SERVICE_KEY_RE.search(fn.body))
        return self._admin_cache[fn.key]

    def module_admin_consts(self, sf: SourceFile) -> set[str]:
        names = set()
        for m in re.finditer(r"(?:export\s+)?const\s+(\w+)\s*=\s*createClient\s*\(([^;]*)", sf.text):
            if SERVICE_KEY_RE.search(m.group(2)) or (
                SERVICE_KEY_RE.search(sf.text)
                and "createClient" in m.group(0)
                and not re.search(r"ANON|PUBLISHABLE", m.group(2))
            ):
                names.add(m.group(1))
        return names

    def admin_names_in_scope(self, sf: SourceFile) -> set[str]:
        names = set(self.module_admin_consts(sf))
        for local, (module, imported) in sf.imports.items():
            target = self.project.resolve_module(sf, module)
            if target and imported in self.module_admin_consts(target):
                names.add(local)
        return names

    def _call_is_admin(self, sf: SourceFile, callee: str, args: str) -> bool:
        fn = self.project.resolve_function(sf, callee)
        if fn is not None:
            return self.is_admin_factory(fn)
        if callee in {"createClient", "createServerClient"}:
            return bool(SERVICE_KEY_RE.search(args))
        return False

    # -- tracing ---------------------------------------------------------------
    def trace(self, entry: FunctionDef, tainted_params: set[str]) -> Flow:
        flow = Flow(entry=entry)
        self._walk(entry, set(tainted_params), set(), flow, depth=0, visited=set())
        return flow

    def _walk(
        self,
        fn: FunctionDef,
        tainted: set[str],
        identity: set[str],
        flow: Flow,
        depth: int,
        visited: set[str],
    ) -> None:
        if fn.key in visited or depth > 4:
            return
        visited.add(fn.key)
        sf = self.project.file_for(fn)
        body = fn.body
        base = fn.body_offset

        def line(offset: int) -> int:
            return sf.lines.line_of(base + offset)

        def is_tainted(expr: str) -> bool:
            if SOURCE_RE.search(expr):
                return True
            return any(re.search(rf"\b{re.escape(t)}\b", expr) for t in tainted)

        def is_identity(expr: str) -> bool:
            return any(re.search(rf"\b{re.escape(i)}\b", expr) for i in identity)

        admin_vars = self.admin_names_in_scope(sf)
        flow.trail.append((sf.rel, fn.line, fn.name))
        flow.functions.append(fn)
        # The same set object keeps growing below, so the stored view is complete.
        flow.tainted_by_function[fn.key] = tainted

        for m in AUTH_VERIFIED_RE.finditer(body):
            flow.verified_auth.append((sf.rel, line(m.start())))
        for m in AUTH_SESSION_RE.finditer(body):
            flow.session_auth.append((sf.rel, line(m.start())))
        for m in SIGNATURE_RE.finditer(body):
            flow.signature_checks.append((sf.rel, line(m.start())))
        secret_source = sf.text if sf.kind == "edge-function" else body
        for m in _SECRET_ENV_ASSIGN_RE.finditer(secret_source):
            if re.search(
                rf"(?:!==?|===?)\s*`?(?:Bearer\s*)?(?:\$\s*\{{?\s*)?{m.group(1)}\b|\b{m.group(1)}\s*(?:!==?|===?)", body
            ):
                flow.signature_checks.append(
                    (sf.rel, sf.lines.line_of(m.start()) if secret_source is sf.text else line(m.start()))
                )

        for asg in iter_assignments(body):
            names = lhs_names(asg.lhs)
            rhs = asg.rhs
            call = re.search(r"(?:await\s+)?(\w+)\s*\(([^;]*)", rhs)
            if call and self._call_is_admin(sf, call.group(1), call.group(2)):
                admin_vars.update(names)
                continue
            if AUTH_VERIFIED_RE.search(rhs) or AUTH_SESSION_RE.search(rhs):
                identity.update(names)
                tainted.difference_update(names)
                continue
            if call:
                callee = self.project.resolve_function(sf, call.group(1))
                if callee is not None and AUTH_VERIFIED_RE.search(callee.body):
                    identity.update(names)
                    flow.verified_auth.append((sf.rel, line(asg.start)))
                    continue
            if is_tainted(rhs):
                tainted.update(names)
                identity.difference_update(names)
            elif is_identity(rhs):
                identity.update(names)

        for m in _QUERY_RE.finditer(body):
            client, called, table = m.group(1), m.group(2), m.group(3)
            if client == "storage":
                continue
            admin = client in admin_vars or bool(called and self._call_is_admin(sf, client, ""))
            chain = body[m.start() : statement_end(body, m.end())]
            filters = [(f.group(2), f.group(3).strip()) for f in _FILTER_RE.finditer(chain)]
            filters += _match_object_filters(chain)
            query = Query(
                file=sf.rel,
                line=line(m.start()),
                table=table,
                admin=admin,
                client=client,
                mutation=bool(_MUTATION_RE.search(chain)),
                filters=filters,
                tainted_filters=[f for f in filters if is_tainted(f[1]) and not is_identity(f[1])],
                identity_filters=[f for f in filters if is_identity(f[1])],
            )
            flow.queries.append(query)
            if "member" in table and query.identity_filters:
                flow.membership_checks.append((sf.rel, query.line, f"membership lookup in {table}"))
            role_match = _ROLE_RE.search(body)
            if table in {"profiles", "users", "user_roles", "roles"} and query.identity_filters and role_match:
                flow.role_checks.append((sf.rel, line(role_match.start()), "role read from the database"))

        owner_like = OWNER_COLUMNS | TENANT_COLUMNS
        for m in _COMPARE_RE.finditer(body):
            left, right = m.group(1), m.group(3)
            for a, b in ((left, right), (right, left)):
                if not is_identity(a):
                    continue
                field_name = b.split(".")[-1].strip("?'\"[]")
                if field_name in owner_like or (field_name == "id" and "." in b):
                    flow.ownership_checks.append((sf.rel, line(m.start()), f"{b} {m.group(2)} {a}"))
                elif is_tainted(b):
                    flow.input_checks.append((sf.rel, line(m.start()), f"{b} {m.group(2)} {a}"))

        for m in _CALL_RE.finditer(body):
            name = m.group(1)
            if name in _KEYWORDS or name == fn.name:
                continue
            callee = self.project.resolve_function(sf, name)
            if callee is None or CLIENT_FACTORY_RE.search(callee.body):
                continue
            open_idx = m.end() - 1
            depth_count = 0
            close_idx = open_idx
            for i in range(open_idx, len(body)):
                if body[i] == "(":
                    depth_count += 1
                elif body[i] == ")":
                    depth_count -= 1
                    if depth_count == 0:
                        close_idx = i
                        break
            args = split_top_level(body[open_idx + 1 : close_idx])
            callee_tainted: set[str] = set()
            callee_identity: set[str] = set()
            for index, param in enumerate(callee.params):
                if index < len(args):
                    if is_tainted(args[index]) and not is_identity(args[index]):
                        callee_tainted.add(param)
                    elif is_identity(args[index]):
                        callee_identity.add(param)
            self._walk(callee, callee_tainted, callee_identity, flow, depth + 1, visited)


def entry_points(project: Project) -> list[tuple[FunctionDef, set[str]]]:
    """Server entry points and the parameters an attacker controls."""
    entries: list[tuple[FunctionDef, set[str]]] = []
    for sf in project.files.values():
        kind = sf.kind
        for fn in sf.functions:
            if not fn.exported:
                continue
            if (
                (kind == "route" and fn.name in {"GET", "POST", "PUT", "PATCH", "DELETE"})
                or kind == "action"
                or (kind == "pages-api" and fn.default_export)
                or (kind == "server-component" and fn.default_export)
                or (kind == "edge-function" and fn.default_export)
            ):
                entries.append((fn, set(fn.params)))
    return entries
