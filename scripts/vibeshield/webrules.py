"""Web-layer checks: raw HTML rendering, server-side fetches, redirects and signed URLs.

All four rules ask the same question of an expression at a sink: where does this
value come from? The answer is worked out on the source text, following local
variable declarations, `.map()` callbacks and calls into local helpers, in the
same lightweight style as the rest of VibeShield (see docs/limitations.md). When
the origin cannot be worked out the rules stay quiet: a missed exotic variant is
cheaper than a CI gate that cries wolf.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field

from vibeshield.checks import make
from vibeshield.flow import SERVICE_KEY_RE, Flow, Tracer
from vibeshield.jsmodel import FunctionDef, Project, SourceFile, param_names
from vibeshield.model import Finding, Location
from vibeshield.textutil import match_bracket, split_top_level, statement_end

# -- expression text helpers ----------------------------------------------------------


_REGEX_BEFORE = set("(,=:[!&|?{};+-*%~^")
_REGEX_KEYWORDS = ("return", "typeof", "case", "in", "of", "delete", "void", "throw", "yield", "await")


def _regex_end(src: str, i: int) -> int:
    """If the `/` at ``i`` starts a regex literal, the index of its closing `/`; else -1."""
    j = i - 1
    while j >= 0 and src[j] in " \t\r\n":
        j -= 1
    if j >= 0 and src[j] not in _REGEX_BEFORE:
        word = re.search(r"[\w$]+$", src[: j + 1])
        if not word or word.group(0) not in _REGEX_KEYWORDS:
            return -1
    k = i + 1
    in_class = False
    while k < len(src):
        c = src[k]
        if c == "\n":
            return -1
        if c == "\\":
            k += 2
            continue
        if c == "[":
            in_class = True
        elif c == "]":
            in_class = False
        elif c == "/" and not in_class:
            return k if k > i + 1 else -1
        k += 1
    return -1


def _mask(src: str, newlines: bool = False) -> str:
    """Same-length copy of ``src`` with string, regex and comment contents blanked.

    Template literal text is blanked too, but `${...}` code inside it is kept, so
    top-level operators and brackets can be found with plain scanning. With
    ``newlines`` the line breaks inside template literals are blanked as well.
    """
    out = list(src)
    n = len(src)

    def blank(i: int) -> None:
        if src[i] != "\n" or newlines:
            out[i] = "_"

    def template(i: int) -> int:
        # i is just past the opening backtick; returns the index of the closing one.
        while i < n:
            c = src[i]
            if c == "\\":
                blank(i)
                if i + 1 < n:
                    blank(i + 1)
                i += 2
                continue
            if c == "`":
                return i
            if c == "$" and i + 1 < n and src[i + 1] == "{":
                i = code(i + 2, "}") + 1
                continue
            blank(i)
            i += 1
        return n

    def code(i: int, closer: str) -> int:
        depth = 0
        while i < n:
            c = src[i]
            if c in "'\"":
                j = i + 1
                while j < n and src[j] != c and src[j] != "\n":
                    if src[j] == "\\" and j + 1 < n:
                        blank(j)
                        j += 1
                    blank(j)
                    j += 1
                i = j + 1
                continue
            if c == "`":
                i = template(i + 1) + 1
                continue
            if c == "/" and i + 1 < n and src[i + 1] == "/":
                while i < n and src[i] != "\n":
                    blank(i)
                    i += 1
                continue
            if c == "/" and i + 1 < n and src[i + 1] == "*":
                end = src.find("*/", i + 2)
                end = n if end == -1 else end + 2
                for k in range(i, end):
                    blank(k)
                i = end
                continue
            if c == "/":
                end = _regex_end(src, i)
                if end != -1:
                    for k in range(i + 1, end):
                        blank(k)
                    i = end + 1
                    continue
            if c in "([{":
                depth += 1
            elif c in ")]}":
                if depth == 0 and c == closer:
                    return i
                depth = max(depth - 1, 0)
            i += 1
        return n

    code(0, "")
    return "".join(out)


def _split_top(expr: str, ops: tuple[str, ...]) -> list[str] | None:
    """Split ``expr`` on any of ``ops`` at bracket depth 0, outside strings."""
    masked = _mask(expr)
    parts: list[str] = []
    depth = 0
    last = 0
    i = 0
    found = False
    while i < len(masked):
        c = masked[i]
        if c in "([{":
            depth += 1
        elif c in ")]}":
            depth = max(depth - 1, 0)
        elif depth == 0:
            for op in ops:
                if not masked.startswith(op, i):
                    continue
                if op == "+" and (masked.startswith(("++", "+="), i) or not expr[last:i].strip()):
                    continue
                if op == "&&" and masked.startswith("&&=", i):
                    continue
                if op in {"||", "??"} and masked.startswith(op + "=", i):
                    continue
                parts.append(expr[last:i])
                last = i + len(op)
                i = last - 1
                found = True
                break
        i += 1
    if not found:
        return None
    parts.append(expr[last:])
    return [p.strip() for p in parts]


def _ternary(expr: str) -> tuple[str, str, str] | None:
    masked = _mask(expr)
    depth = 0
    q = -1
    nested = 0
    for i, c in enumerate(masked):
        if c in "([{":
            depth += 1
        elif c in ")]}":
            depth = max(depth - 1, 0)
        elif depth == 0 and c == "?":
            if masked.startswith(("??", "?."), i) or (i > 0 and masked[i - 1] == "?"):
                continue
            if q == -1:
                q = i
            else:
                nested += 1
        elif depth == 0 and c == ":" and q != -1:
            if nested:
                nested -= 1
                continue
            return expr[:q].strip(), expr[q + 1 : i].strip(), expr[i + 1 :].strip()
    return None


_PREFIX_RE = re.compile(r"^(?:await|typeof|void)\s+")
_SUFFIX_RE = re.compile(r"\s+(?:as\s+[\w.<>\[\]|' \"]+|satisfies\s+[\w.<>\[\]|]+)$")


def _norm(expr: str) -> str:
    expr = expr.strip().rstrip(";").strip()
    while True:
        before = expr
        expr = _PREFIX_RE.sub("", expr).strip()
        expr = _SUFFIX_RE.sub("", expr).strip()
        if expr.endswith("!") and not expr.endswith("!="):
            expr = expr[:-1].strip()
        if expr.startswith("(") and match_bracket(_mask(expr), 0) == len(expr) - 1:
            expr = expr[1:-1].strip()
        if expr == before:
            return expr


def _template_parts(expr: str) -> list[tuple[bool, str]] | None:
    """Split a whole template literal into (is_code, text) parts."""
    if not (len(expr) >= 2 and expr.startswith("`") and expr.endswith("`")):
        return None
    masked = _mask(expr)
    if masked.find("`", 1) != len(expr) - 1:
        return None
    parts: list[tuple[bool, str]] = []
    i, n, start = 1, len(expr) - 1, 1
    while i < n:
        if expr[i] == "\\":
            i += 2
            continue
        if expr.startswith("${", i):
            close = match_bracket(masked, i + 1, "{", "}")
            if close == -1:
                return None
            if i > start:
                parts.append((False, expr[start:i]))
            parts.append((True, expr[i + 2 : close].strip()))
            i = start = close + 1
            continue
        i += 1
    if n > start:
        parts.append((False, expr[start:n]))
    return parts


def _is_string_literal(expr: str) -> bool:
    if len(expr) < 2 or expr[0] not in "'\"`" or expr[-1] != expr[0]:
        return False
    if expr[0] == "`" and "${" in expr:
        return False
    return _mask(expr).find(expr[0], 1) == len(expr) - 1


def _call(expr: str) -> tuple[str, list[str]] | None:
    """``callee(args)`` spanning the whole expression, with an optional `new`."""
    masked = _mask(expr)
    if not masked.endswith(")"):
        return None
    depth = 0
    for i in range(len(masked) - 1, -1, -1):
        c = masked[i]
        if c == ")":
            depth += 1
        elif c == "(":
            depth -= 1
            if depth == 0:
                callee = expr[:i].strip()
                if callee.endswith("?."):
                    callee = callee[:-2]
                if not callee or not re.fullmatch(r"(?:new\s+)?[\w$][\w$.?!\[\]()\s]*", _mask(callee)):
                    return None
                inner = expr[i + 1 : -1]
                return callee, split_top_level(inner) if inner.strip() else []
    return None


def _member(expr: str) -> tuple[str, str] | None:
    """``base.name`` / ``base?.name`` / ``base[...]`` as (base, accessor)."""
    masked = _mask(expr)
    if masked.endswith("]"):
        depth = 0
        for i in range(len(masked) - 1, -1, -1):
            if masked[i] == "]":
                depth += 1
            elif masked[i] == "[":
                depth -= 1
                if depth == 0:
                    base = expr[:i].strip()
                    base = base[:-2] if base.endswith("?.") else base
                    return (base, expr[i:]) if base else None
        return None
    m = re.search(r"\??\.\s*([\w$]+)$", masked)
    if m and m.start() > 0:
        return expr[: m.start()].strip(), m.group(1)
    return None


_IDENT_RE = re.compile(r"[A-Za-z_$][\w$]*")


def _refs(expr: str, names: set[str]) -> bool:
    masked = _mask(expr)
    return any(re.search(rf"(?<![\w$.]){re.escape(n)}(?![\w$])", masked) for n in names)


def _strip_index(expr: str) -> str:
    """Blank out `table[key]` lookups so a key used only as an index does not count."""
    masked = _mask(expr)
    out = list(expr)
    for m in re.finditer(r"\[", masked):
        close = match_bracket(masked, m.start(), "[", "]")
        if close != -1 and m.start() > 0 and re.match(r"[\w$)\]]", masked[m.start() - 1]):
            for k in range(m.start(), close + 1):
                out[k] = " "
    return "".join(out)


# -- scopes and declarations --------------------------------------------------------------

_DECL_RE = re.compile(r"(?:const|let|var)\s+(\{[^=;]*?\}|\[[^=;]*?\]|[\w$]+)\s*(?::\s*[^=;]+?)?=(?!=|>)\s*")
_BIND_RE = re.compile(
    r"(\([^()]*\)|[\w$][\w$.?\[\]'\"()]*?)\??\s*\.\s*(?:map|flatMap|forEach|filter|find|some|every)\(\s*(?:async\s*)?"
    r"(?:\(\s*([^)]*?)\s*\)|([\w$]+))\s*(?::\s*[\w$<>\[\]|. ]+)?=>"
)
_FOR_OF_RE = re.compile(r"for\s*\(\s*(?:const|let|var)\s+([\w$]+|\{[^}]*\}|\[[^\]]*\])\s+of\s+([^)]+)\)")


@dataclass(frozen=True)
class Decl:
    start: int  # absolute offset of the declaration in its file
    lhs: str
    rhs: str  # raw source text
    rhs_start: int


def _names(lhs: str) -> list[str]:
    lhs = lhs.strip()
    if not lhs:
        return []
    if lhs[0] not in "{[":
        return [lhs]
    names = []
    for part in split_top_level(lhs[1:-1]):
        part = part.split("=")[0].strip().lstrip(".")
        if ":" in part:
            part = part.split(":", 1)[1].strip()
        if part and part[0] in "{[":
            names += _names(part)
        elif re.fullmatch(r"[\w$]+", part):
            names.append(part)
    return names


def _param_list(params: str | None) -> list[str]:
    if not params:
        return []
    params = params.strip()
    return _names(params if params[0] in "{[" else f"[{params}]")


def _parse_function(sf: SourceFile, masked: str, name: str, exported: bool) -> FunctionDef | None:
    q = re.escape(name)
    export = r"export\s+" if exported else r"(?:export\s+)?"
    m = re.search(rf"{export}(?:async\s+)?function\s*\*?\s*{q}\s*(?:<[^>()]*>)?\s*\(", masked) or re.search(
        rf"{export}(?:const|let)\s+{q}\s*(?::[^=;]+)?=\s*(?:async\s*)?(?:function\s*\w*\s*)?\(", masked
    )
    if m is None:
        return None
    open_paren = m.end() - 1
    close_paren = match_bracket(masked, open_paren)
    if close_paren == -1:
        return None
    brace = re.compile(r"\s*(?::\s*[^{=]+?)?\s*(?:=>\s*)?\{").match(masked, close_paren + 1)
    if brace is None:
        return None
    start = brace.end() - 1
    end = match_bracket(masked, start, "{", "}")
    if end == -1:
        return None
    return FunctionDef(
        name=name,
        file=sf.rel,
        params=param_names(sf.text[open_paren + 1 : close_paren]),
        body=sf.text[start : end + 1],
        body_offset=start,
        line=sf.lines.line_of(m.start()),
        exported=exported or masked[m.start() : m.start() + 6] == "export",
    )


_BANG_EOL_RE = re.compile(
    r"!\s*\n(?=\s*(?:const|let|var|return|if|for|while|await|throw|try|export|function|async|switch)\b)"
)


class _Decls:
    """Declarations of every file, computed once."""

    def __init__(self) -> None:
        self._cache: dict[str, list[Decl]] = {}
        self._masked: dict[str, str] = {}
        self._fallback: dict[tuple[str, str], FunctionDef | None] = {}

    def masked(self, sf: SourceFile) -> str:
        """The file with strings, regexes and comments blanked, template line breaks included."""
        if sf.rel not in self._masked:
            self._masked[sf.rel] = _mask(sf.raw, newlines=True)
        return self._masked[sf.rel]

    def function(self, project: Project, sf: SourceFile, name: str) -> FunctionDef | None:
        """Resolve a called name like Project.resolve_function, re-parsing files it could not read.

        The project model does not understand regex literals, so a helper full of
        `.replace(/[(]/g, ...)` calls can be missing from it.
        """
        fn = project.resolve_function(sf, name)
        if fn is not None:
            return fn
        target, wanted, exported = sf, name, False
        if name in sf.imports:
            module, imported = sf.imports[name]
            resolved = project.resolve_module(sf, module)
            if resolved is None or imported in {"default", "*"}:
                return None
            target, wanted, exported = resolved, imported, True
        key = (target.rel, wanted)
        if key not in self._fallback:
            self._fallback[key] = _parse_function(target, self.masked(target), wanted, exported)
        return self._fallback[key]

    def of(self, sf: SourceFile) -> list[Decl]:
        if sf.rel not in self._cache:
            found: list[Decl] = []
            masked = self.masked(sf)
            for m in _DECL_RE.finditer(masked):
                end = statement_end(masked, m.end())
                # A non-null assertion at the end of a line (`get('x')!`) does not continue the statement.
                cut = _BANG_EOL_RE.search(masked, m.end(), end)
                end = cut.start() + 1 if cut else end
                found.append(Decl(m.start(), sf.raw[m.start(1) : m.end(1)], sf.raw[m.end() : end], m.end()))
            self._cache[sf.rel] = found
        return self._cache[sf.rel]


@dataclass
class Ctx:
    """Where an expression sits: its file, enclosing functions and position."""

    project: Project
    decls: _Decls
    sf: SourceFile
    pos: int  # absolute offset of the expression
    chain: list[FunctionDef]  # enclosing functions, innermost first

    def at(self, pos: int) -> Ctx:
        return Ctx(self.project, self.decls, self.sf, pos, _enclosing(self.sf, pos))

    def src(self) -> tuple[str, int]:
        return (self.sf.rel, self.sf.lines.line_of(self.pos))


def _enclosing(sf: SourceFile, pos: int) -> list[FunctionDef]:
    inside = [fn for fn in sf.functions if fn.body_offset <= pos < fn.body_offset + len(fn.body)]
    return sorted(inside, key=lambda fn: len(fn.body))


def _lookup(ctx: Ctx, name: str) -> Decl | None:
    """The declaration of ``name`` visible at ``ctx.pos``."""
    decls = ctx.decls.of(ctx.sf)
    for fn in ctx.chain:
        lo, hi = fn.body_offset, min(fn.body_offset + len(fn.body), ctx.pos)
        best = None
        for d in decls:
            if lo <= d.start < hi and name in _names(d.lhs):
                inner = _enclosing(ctx.sf, d.start)
                if inner and inner[0].key != fn.key and len(inner[0].body) < len(fn.body):
                    continue  # declared inside a nested function
                best = d
        if best is not None:
            return best
    for d in decls:
        if not _enclosing(ctx.sf, d.start) and name in _names(d.lhs):
            return d
    return None


def _binding(ctx: Ctx, name: str) -> tuple[str, int] | None:
    """The collection a callback or for-of loop variable iterates over."""
    for fn in ctx.chain:
        lo = fn.body_offset
        hi = min(ctx.pos, fn.body_offset + len(fn.body))
        text = ctx.sf.text[lo:hi]
        best: tuple[int, str, int] | None = None
        for m in _BIND_RE.finditer(text):
            params = m.group(2) if m.group(2) is not None else m.group(3)
            if name in _param_list(params):
                best = (m.start(), ctx.sf.raw[lo + m.start(1) : lo + m.end(1)], lo + m.start(1))
        for m in _FOR_OF_RE.finditer(text):
            if name in _names(m.group(1)) and (best is None or m.start() > best[0]):
                best = (m.start(), ctx.sf.raw[lo + m.start(2) : lo + m.end(2)], lo + m.start(2))
        if best is not None:
            return best[1], best[2]
    return None


def _param_owner(ctx: Ctx, name: str) -> FunctionDef | None:
    for fn in ctx.chain:
        if name in fn.params:
            return fn
    return None


def _imported(ctx: Ctx, name: str) -> tuple[SourceFile, Decl] | None:
    if name not in ctx.sf.imports:
        return None
    module, imported = ctx.sf.imports[name]
    target = ctx.project.resolve_module(ctx.sf, module)
    if target is None:
        return None
    if not re.search(rf"export\s+(?:const|let|var)\s+{re.escape(imported)}\b", target.text):
        return None
    for d in ctx.decls.of(target):
        if imported in _names(d.lhs) and not _enclosing(target, d.start):
            return target, d
    return None


# -- VS-XSS-001 ------------------------------------------------------------------------------

_SANITIZER_RE = re.compile(
    r"\b(?:DOMPurify|dompurify|purify|sanitize\w*|filterXSS|xss|escape\w*|htmlEscape|"
    r"encodeHTML|encodeHtml|he\.(?:encode|escape)|insane)\s*[.(]",
    re.I,
)
_ESCAPE_TEXT_RE = re.compile(r"&lt;|&amp;|&#0*60;|&#x0*3c;", re.I)
_TAG_LITERAL_RE = re.compile(r"<\s*/?\s*[a-zA-Z][\w-]*(?:[\s>/]|$)")
_DB_READ_RE = re.compile(r"\.from\(\s*['\"`][\w.-]+['\"`]\s*\)\s*\.\s*select\s*\(|\.rpc\(\s*['\"`]")
_IO_CALL_RE = re.compile(
    r"\b(?:readFile\w*|fetch|from|select|rpc|query|findUnique|findFirst|findMany|getItem|getDoc)\s*\("
)
_STRING_METHODS = {
    "replace",
    "replaceAll",
    "trim",
    "trimStart",
    "trimEnd",
    "toString",
    "slice",
    "substring",
    "substr",
    "concat",
    "join",
    "toLowerCase",
    "toUpperCase",
    "padStart",
    "padEnd",
    "normalize",
    "at",
    "map",
    "flatMap",
    "filter",
    "split",
}
_PASS_FUNCS = {"String", "decodeURIComponent", "decodeURI", "encodeURI"}
_SAFE_NAME_RE = re.compile(r"(?i)sanitiz|purif|escaped|safe_?html|clean_?html|^safe[A-Z_]|^clean[A-Z_]")
_TEST_FILE_RE = re.compile(r"(^|/)(__tests__|__mocks__|tests?|e2e|cypress|playwright)/|\.(test|spec|stories)\.\w+$")
_RANK = {"const": 0, "safe": 1, "unknown": 2, "data": 3, "unsafe": 4}


@dataclass
class XVal:
    """What a value rendered as HTML is: constant, sanitized, data, or HTML built unsafely from data."""

    kind: str = "const"
    origins: set[str] = field(default_factory=set)
    helper: tuple[str, int, str] | None = None
    source: tuple[str, int] | None = None

    def merge(self, other: XVal) -> XVal:
        kind = self.kind if _RANK[self.kind] >= _RANK[other.kind] else other.kind
        return XVal(kind, self.origins | other.origins, self.helper or other.helper, self.source or other.source)


def _combine(values: list[XVal]) -> XVal:
    out = XVal()
    for v in values:
        out = out.merge(v)
    return out


def _calls_unknown(rhs: str) -> bool:
    """A plain function call (not a method of the value) that is not a known pass-through."""
    return any(
        m.group(1) not in _PASS_FUNCS | {"if", "await"} for m in re.finditer(r"(?<![\w$.])([\w$]+)\s*\(", _mask(rhs))
    )


class _Xss:
    def __init__(self, project: Project, decls: _Decls) -> None:
        self.project = project
        self.decls = decls
        self._helpers: dict[str, str] = {}
        # markdown-it escapes raw HTML unless it is created with `html: true`.
        self._markdown_html = {
            rel
            for rel, sf in project.files.items()
            if "markdown-it" in sf.raw and re.search(r"html\s*:\s*true", sf.text)
        }

    def helper_kind(self, fn: FunctionDef) -> str:
        """escapes, builds (HTML from its parameters), db (reads the database) or none."""
        if fn.key not in self._helpers:
            self._helpers[fn.key] = "none"  # guards recursion
            sf = self.project.file_for(fn)
            raw = sf.raw[fn.body_offset : fn.body_offset + len(fn.body)]
            if _SANITIZER_RE.search(raw) or _ESCAPE_TEXT_RE.search(raw):
                kind = "escapes"
            elif self._builds_html(sf, fn, raw):
                kind = "builds"
            elif _DB_READ_RE.search(fn.body):
                kind = "db"
            else:
                kind = "none"
            self._helpers[fn.key] = kind
        return self._helpers[fn.key]

    def _derived(self, sf: SourceFile, fn: FunctionDef) -> set[str]:
        """Parameters and the local names computed from them by string operations."""
        derived = set(fn.params)
        hi = fn.body_offset + len(fn.body)
        for _ in range(3):
            for d in self.decls.of(sf):
                if not fn.body_offset <= d.start < hi or set(_names(d.lhs)) <= derived:
                    continue
                rhs = _strip_index(d.rhs)
                if _refs(rhs, derived) and not _IO_CALL_RE.search(rhs) and not _calls_unknown(rhs):
                    derived.update(_names(d.lhs))
            for m in _BIND_RE.finditer(fn.body):
                receiver = sf.raw[fn.body_offset + m.start(1) : fn.body_offset + m.end(1)]
                if _refs(_strip_index(receiver), derived):
                    derived.update(_param_list(m.group(2) if m.group(2) is not None else m.group(3)))
        return derived

    def _builds_html(self, sf: SourceFile, fn: FunctionDef, raw: str) -> bool:
        derived = self._derived(sf, fn)
        if not derived:
            return False
        masked = _mask(raw)
        # (a) `.replace(..., '<strong>$1</strong>')` or `.join('<br>')` applied to a value derived from a parameter.
        for m in re.finditer(r"\.\s*(?:replace(?:All)?|join)\s*\(", masked):
            close = match_bracket(masked, m.end() - 1)
            if close == -1 or not _TAG_LITERAL_RE.search(raw[m.end() : close]):
                continue
            start = max(masked.rfind(";", 0, m.start()), masked.rfind("{", 0, m.start()), 0)
            if _refs(_strip_index(raw[start : m.start()]), derived):
                return True
        # (b) a template literal or concatenation that puts a derived value next to a tag.
        i = 0
        while True:
            open_tick = masked.find("`", i)
            if open_tick == -1:
                break
            close_tick = masked.find("`", open_tick + 1)
            if close_tick == -1:
                break
            i = close_tick + 1
            parts = _template_parts(raw[open_tick : close_tick + 1])
            if not parts:
                continue
            has_tag = any(not code and _TAG_LITERAL_RE.search(text) for code, text in parts)
            if has_tag and any(code and _refs(_strip_index(text), derived) for code, text in parts):
                return True
        for m in re.finditer(r"(['\"])\s*<[^'\"\n]*\1\s*\+\s*([\w$]+)|([\w$]+)\s*\+\s*(['\"])\s*</", raw):
            if (m.group(2) or m.group(3)) in derived:
                return True
        # (c) a markdown library that does not sanitize, fed a derived value.
        for m in re.finditer(r"(?<![\w$.])(?:marked(?:\.parse)?|[\w$]+\.makeHtml)\s*\(", masked):
            close = match_bracket(masked, m.end() - 1)
            if close != -1 and _refs(raw[m.end() : close], derived):
                return True
        return False

    def markdown_call(self, ctx: Ctx, callee: str) -> bool:
        if re.fullmatch(r"marked(?:\.parse|\.parseInline)?|[\w$]+\.makeHtml", callee):
            return True
        return bool(re.fullmatch(r"[\w$]+\.render(?:Inline)?", callee)) and ctx.sf.rel in self._markdown_html

    def eval(self, expr: str, ctx: Ctx, depth: int = 0) -> XVal:
        e = _norm(expr)
        if not e:
            return XVal()
        if depth > 8:
            return XVal("unknown")
        if re.fullmatch(r"-?[\d.]+|true|false|null|undefined", e) or _is_string_literal(e):
            return XVal()
        if re.match(r"JSON\.stringify\s*\(", e) and _call(e):
            return XVal("safe")
        parts = _template_parts(e)
        if parts is not None:
            return _combine([self.eval(text, ctx, depth + 1) for code, text in parts if code])
        tern = _ternary(e)
        if tern:
            return self.eval(tern[1], ctx, depth + 1).merge(self.eval(tern[2], ctx, depth + 1))
        split = _split_top(e, ("||", "??", "&&", "+"))
        if split:
            return _combine([self.eval(p, ctx, depth + 1) for p in split])
        if e[0] in "[{":
            inner = e[1:-1]
            values = [p.split(":", 1)[-1] if e[0] == "{" else p for p in split_top_level(inner)]
            return _combine([self.eval(v.strip().lstrip("."), ctx, depth + 1) for v in values])
        if e[0] == "<":
            return XVal("unknown")  # JSX
        call = _call(e)
        if call:
            if _SANITIZER_RE.match(call[0] + "("):
                return XVal("safe")
            return self._eval_call(call[0], call[1], ctx, depth)
        member = _member(e)
        if member:
            return self.eval(member[0], ctx, depth + 1)
        if _IDENT_RE.fullmatch(e):
            return self._eval_name(e, ctx, depth)
        return XVal("unknown")

    def _state(self, decl: Decl, ctx: Ctx, depth: int) -> XVal:
        """React state: whatever its setter is called with (`setPost(data)` after a query)."""
        out = XVal("data", {"state"}, source=ctx.src())
        names = _names(decl.lhs)
        if len(names) < 2 or not ctx.chain:
            return out
        component = ctx.chain[0]
        masked = self.decls.masked(ctx.sf)
        lo, hi = component.body_offset, component.body_offset + len(component.body)
        for m in re.finditer(rf"(?<![\w$.]){re.escape(names[1])}\s*\(", masked[lo:hi]):
            open_idx = lo + m.end() - 1
            close = match_bracket(masked, open_idx)
            if close == -1 or close == open_idx + 1:
                continue
            arg = ctx.sf.raw[open_idx + 1 : close]
            if re.match(r"\s*(?:\(\s*[\w$]*\s*\)|[\w$]+)\s*=>", arg):
                continue  # an updater function
            val = self.eval(arg, ctx.at(open_idx + 1), depth + 1)
            if val.kind == "data" and val.origins & {"db", "request"}:
                return XVal("data", val.origins, source=val.source)
        return out

    def _eval_call(self, callee: str, args: list[str], ctx: Ctx, depth: int) -> XVal:
        def args_val() -> XVal:
            return _combine([self.eval(a, ctx, depth + 1) for a in args])

        if callee.startswith("new "):
            return XVal("unknown")
        if self.markdown_call(ctx, callee):
            val = args_val()
            if val.kind in {"const", "safe"}:
                return val
            return XVal("unsafe", val.origins, (ctx.sf.rel, ctx.sf.lines.line_of(ctx.pos), callee), val.source)
        member = _member(callee)
        if member and not member[1].startswith("["):
            receiver, method = member
            if method in _STRING_METHODS:
                return self.eval(receiver, ctx, depth + 1).merge(args_val())
            if method in {"get", "getAll"} and re.search(r"(?:^|\.)searchParams$", receiver):
                return XVal("data", {"request"}, source=ctx.src())
            return XVal("unknown")
        if not _IDENT_RE.fullmatch(callee):
            return XVal("unknown")
        if callee in _PASS_FUNCS:
            return args_val()
        fn = self.decls.function(self.project, ctx.sf, callee)
        if fn is None:
            return XVal("unknown")
        kind = self.helper_kind(fn)
        if kind == "escapes":
            return XVal("safe")
        if kind == "db":
            return XVal("data", {"db"}, source=(fn.file, fn.line))
        if kind == "builds":
            val = args_val()
            if val.kind in {"const", "safe"}:
                return XVal()
            return XVal("unsafe", val.origins, (fn.file, fn.line, fn.name), val.source)
        return XVal("unknown")

    def _eval_name(self, name: str, ctx: Ctx, depth: int) -> XVal:
        if _SAFE_NAME_RE.search(name):
            return XVal("safe")
        decl = _lookup(ctx, name)
        if decl is not None:
            here = ctx.at(decl.rhs_start)
            rhs = _norm(decl.rhs)
            if _DB_READ_RE.search(rhs):
                return XVal("data", {"db"}, source=here.src())
            if re.match(r"(?:React\.)?use(?:State|Reducer)\b", rhs):
                return self._state(decl, here, depth)
            if re.search(r"\breq(?:uest)?\s*\.\s*(?:json|formData|text)\s*\(", rhs):
                return XVal("data", {"request"}, source=here.src())
            return self.eval(decl.rhs, here, depth + 1)
        bound = _binding(ctx, name)
        if bound is not None:
            return self.eval(bound[0], ctx.at(bound[1]), depth + 1)
        owner = _param_owner(ctx, name)
        if owner is not None:
            if ctx.sf.kind in {"server-component", "route"} and owner.exported and name in {"searchParams", "params"}:
                return XVal("data", {"request"}, source=(ctx.sf.rel, owner.line))
            return XVal("data", {"prop"}, source=(ctx.sf.rel, owner.line))
        imported = _imported(ctx, name)
        if imported is not None:
            target, d = imported
            return self.eval(d.rhs, Ctx(self.project, self.decls, target, d.rhs_start, []), depth + 1)
        return XVal("unknown")


_HTML_SINK_RES = (
    (re.compile(r"dangerouslySetInnerHTML\s*=\s*\{\s*\{"), "dangerouslySetInnerHTML"),
    (re.compile(r"\.\s*(?:innerHTML|outerHTML)\s*\+?=(?!=)\s*"), "innerHTML"),
    (re.compile(r"\.\s*insertAdjacentHTML\s*\("), "insertAdjacentHTML"),
)


def _value_end(text: str, start: int) -> int:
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


def _html_sinks(sf: SourceFile) -> list[tuple[int, int, str]]:
    """(expression start, expression end, sink name) for every raw-HTML sink in the file."""
    text = sf.text
    sinks: list[tuple[int, int, str]] = []
    for regex, name in _HTML_SINK_RES:
        for m in regex.finditer(text):
            if name == "dangerouslySetInnerHTML":
                close = match_bracket(text, m.end() - 1, "{", "}")
                inner = text[m.end() : close if close != -1 else len(text)]
                key = re.search(r"(?<![\w$])__html\s*:\s*", inner)
                if not key:
                    continue
                start = m.end() + key.end()
                end = _value_end(text, start)
            elif name == "insertAdjacentHTML":
                close = match_bracket(text, m.end() - 1)
                if close == -1:
                    continue
                comma = _value_end(text, m.end())
                if comma >= close:
                    continue
                start = comma + 1
                end = _value_end(text, start)
            else:
                start = m.end()
                end = statement_end(text, start)
            sinks.append((start, end, name))
    return sinks


def _origin_text(val: XVal) -> str:
    where = f" (read at {val.source[0]}:{val.source[1]})" if val.source else ""
    if "request" in val.origins:
        return f"The input comes from the request URL or body{where}."
    if "db" in val.origins:
        return f"The input is stored data read from the database{where}."
    if "state" in val.origins:
        return f"The input is component state filled at runtime{where}."
    return f"The input is a component prop or function argument{where}, not a fixed string."


_SANITIZER_IMPORT_RE = re.compile(
    r"""from\s+['"](?:dompurify|isomorphic-dompurify|sanitize-html|xss|dompurify/\w+)['"]"""
)


def check_xss(project: Project, decls: _Decls) -> list[Finding]:
    findings: list[Finding] = []
    engine = _Xss(project, decls)
    # A project that ships a sanitizer may clean stored HTML when it is saved, not when it is shown.
    sanitizes_somewhere = any(_SANITIZER_IMPORT_RE.search(sf.raw) for sf in project.files.values())
    for sf in project.files.values():
        if _TEST_FILE_RE.search(sf.rel) or not re.search(r"__html|innerHTML|outerHTML|insertAdjacentHTML", sf.text):
            continue
        for start, end, sink in _html_sinks(sf):
            expr = sf.raw[start:end]
            val = engine.eval(expr, Ctx(project, decls, sf, start, _enclosing(sf, start)))
            line = sf.lines.line_of(start)
            shown = " ".join(expr.split())[:100]
            locations = [Location(sf.rel, line, f"{sink} sink")]
            if val.kind == "unsafe" and val.origins:
                strong = bool(val.origins & {"db", "request", "state"})
                evidence = [f"{sf.rel}:{line} passes `{shown}` to `{sink}`."]
                if val.helper:
                    hfile, hline, hname = val.helper
                    if (hfile, hline) == (sf.rel, line):
                        evidence.append(f"`{hname}()` turns markdown into HTML and nothing sanitizes the result.")
                    else:
                        evidence.append(
                            f"{hfile}:{hline} `{hname}()` builds HTML from its input without escaping "
                            "`<` and `&` or sanitizing the result."
                        )
                        locations.append(Location(hfile, hline, "HTML built without escaping"))
                evidence.append(_origin_text(val))
                preconditions = [
                    "The victim opens a link the attacker crafted."
                    if "request" in val.origins
                    else "Another user can write the text that is rendered (a comment, profile, post or message)."
                ]
                if not strong:
                    preconditions.append("The component is given user-written text, not fixed content.")
                confidence = "high" if strong else "medium"
            elif val.kind == "data" and val.origins & {"db", "request"} and not sanitizes_somewhere:
                evidence = [
                    f"{sf.rel}:{line} passes `{shown}` to `{sink}` without escaping or sanitizing it.",
                    _origin_text(val),
                ]
                preconditions = [
                    "The victim opens a link the attacker crafted."
                    if "request" in val.origins
                    else "Users (not only trusted editors) can write the stored HTML or text."
                ]
                confidence = "medium"
            else:
                continue
            if val.source and val.source not in {(loc.file, loc.line) for loc in locations}:
                locations.append(Location(val.source[0], val.source[1], "data source"))
            findings.append(
                make(
                    "VS-XSS-001",
                    locations,
                    evidence,
                    classification="Likely",
                    confidence=confidence,
                    preconditions=preconditions,
                )
            )
    return findings


# -- request-controlled values on the server (SSRF, redirects, storage paths) -------------------

NONE, ORIGIN_CONCAT, FULL = 0, 1, 2
_ORIGIN_RE = re.compile(
    r"(?i)(?:^|\.)(?:origin|siteUrl|site_url|baseUrl|base_url|appUrl|app_url)$|process\.env\.\w*URL\w*"
)
_PASS_METHODS = {"toString", "trim", "trimStart", "trimEnd", "toLowerCase", "join", "replace", "replaceAll"}
_URL_PARTS = {"pathname", "origin", "host", "hostname", "protocol", "port", "search", "hash"}


@dataclass
class Ctl:
    """How much of a value the caller chooses, where it was read, and the names it passed through."""

    level: int = NONE
    source: tuple[str, int] | None = None
    names: set[str] = field(default_factory=set)
    # Form fields or query keys read with `.get('key')`.
    keys: set[str] = field(default_factory=set)

    def merge(self, other: Ctl) -> Ctl:
        best = self if self.level >= other.level else other
        return Ctl(
            best.level, best.source or self.source or other.source, self.names | other.names, self.keys | other.keys
        )


class _Control:
    """Does the caller choose this value? Evaluated inside the functions of one traced flow."""

    def __init__(self, project: Project, decls: _Decls, flow: Flow) -> None:
        self.project = project
        self.decls = decls
        self.flow = flow
        self.entry = flow.entry
        self.entry_kind = project.files[flow.entry.file].kind

    def ctx(self, fn: FunctionDef, offset: int) -> Ctx:
        sf = self.project.file_for(fn)
        pos = fn.body_offset + offset
        return Ctx(self.project, self.decls, sf, pos, _enclosing(sf, pos))

    def _entry_param(self, name: str, ctx: Ctx) -> bool:
        owner = _param_owner(ctx, name)
        return owner is not None and owner.key == self.entry.key

    def source_obj(self, expr: str, ctx: Ctx, depth: int = 0) -> bool:
        """Is ``expr`` a container of request input (searchParams, a parsed body, FormData)?"""
        e = _norm(expr)
        if depth > 6 or not e:
            return False
        body = re.fullmatch(r"([\w$]+)\s*\.\s*(?:json|formData|text)\(\s*\)", e)
        if body:
            name = body.group(1)
            return bool(re.fullmatch(r"req(?:uest)?", name)) or self._entry_param(name, ctx)
        if re.search(r"(?:^|\.)searchParams$", e) or re.fullmatch(r"req(?:uest)?\.(?:query|body)", e):
            return True
        call = _call(e)
        if call:
            callee, args = call
            if re.search(r"(?:^|\.)(?:parse|safeParse|parseAsync|safeParseAsync|fromEntries)$", callee) and args:
                return self.source_obj(args[0], ctx, depth + 1)
            return False
        member = _member(e)
        if member:
            base, accessor = member
            if accessor in {"data", "searchParams", "params", "query", "body"}:
                return self.source_obj(base, ctx, depth + 1) or (
                    accessor in {"searchParams", "params"}
                    and _IDENT_RE.fullmatch(base) is not None
                    and self._entry_param(base, ctx)
                )
            return False
        if not _IDENT_RE.fullmatch(e):
            return False
        decl = _lookup(ctx, e)
        if decl is not None:
            here = ctx.at(decl.rhs_start)
            if decl.lhs.startswith("{") and e == "searchParams":
                return True
            if decl.lhs.startswith("{") and e in {"params", "query", "body"}:
                rhs = _norm(decl.rhs)
                return self.source_obj(rhs, here, depth + 1) or (
                    _IDENT_RE.fullmatch(rhs) is not None and self._entry_param(rhs, here)
                )
            return self.source_obj(decl.rhs, here, depth + 1)
        owner = _param_owner(ctx, e)
        if owner is None:
            return False
        if owner.key == self.entry.key:
            return e in {"searchParams", "params"} or self.entry_kind == "action"
        return self._helper_arg(owner, e, depth, "obj").level == FULL

    def _helper_arg(self, fn: FunctionDef, name: str, depth: int, mode: str) -> Ctl:
        """The argument passed for parameter ``name`` at a call site on the flow, if it is request input."""
        if name not in fn.params or depth > 6:
            return Ctl()
        index = fn.params.index(name)
        for caller in self.flow.functions:
            if caller.key == fn.key:
                continue
            caller_sf = self.project.file_for(caller)
            for m in re.finditer(r"(?<![\w$.])([\w$]+)\s*\(", caller.body):
                target = self.project.resolve_function(caller_sf, m.group(1))
                if target is None or target.key != fn.key:
                    continue
                close = match_bracket(caller.body, m.end() - 1)
                if close == -1:
                    continue
                args = split_top_level(caller_sf.raw[caller.body_offset + m.end() : caller.body_offset + close])
                if index >= len(args):
                    continue
                call_ctx = self.ctx(caller, m.start())
                if mode == "obj":
                    if self.source_obj(args[index], call_ctx, depth + 1):
                        return Ctl(FULL, call_ctx.src(), {name})
                    continue
                found = self.value(args[index], call_ctx, mode, depth + 1)
                if found.level == FULL:
                    return Ctl(FULL, found.source or call_ctx.src(), found.names | {name}, found.keys)
        return Ctl()

    def value(self, expr: str, ctx: Ctx, mode: str, depth: int = 0) -> Ctl:
        """How much of ``expr`` the caller controls. ``mode`` is url, redirect or path."""
        e = _norm(expr)
        if depth > 8 or not e or re.fullmatch(r"-?[\d.]+|true|false|null|undefined", e) or _is_string_literal(e):
            return Ctl()
        parts = _template_parts(e)
        if parts is not None:
            return self._sequence(parts, ctx, mode, depth)
        tern = _ternary(e)
        if tern:
            return self.value(tern[1], ctx, mode, depth + 1).merge(self.value(tern[2], ctx, mode, depth + 1))
        either = _split_top(e, ("||", "??"))
        if either:
            out = Ctl()
            for p in either:
                out = out.merge(self.value(p, ctx, mode, depth + 1))
            return out
        plus = _split_top(e, ("+",))
        if plus:
            seq = [(False, p[1:-1]) if _is_string_literal(p) else (True, p) for p in plus]
            return self._sequence(seq, ctx, mode, depth)
        call = _call(e)
        if call:
            return self._value_call(call[0], call[1], ctx, mode, depth)
        member = _member(e)
        if member:
            base, accessor = member
            if accessor not in _URL_PARTS and accessor != "href" and self.source_obj(base, ctx, depth + 1):
                return Ctl(FULL, ctx.src(), {base.split(".")[0]})
            if accessor.startswith("[") or accessor in _URL_PARTS:
                return Ctl()
            inner = self.value(base, ctx, mode, depth + 1)
            return inner if inner.level == FULL else Ctl()
        if _IDENT_RE.fullmatch(e):
            return self._value_name(e, ctx, mode, depth)
        return Ctl()

    def _sequence(self, parts: list[tuple[bool, str]], ctx: Ctx, mode: str, depth: int) -> Ctl:
        parts = [(code, text) for code, text in parts if code or text]
        if not parts:
            return Ctl()
        code, text = parts[0]
        nxt = parts[1] if len(parts) > 1 else None
        if not code:
            if mode == "url":
                # Only `https://${host}...` leaves the host open; a fixed host or a relative path does not.
                if re.fullmatch(r"(?:https?:)?//", text, re.I) and nxt and nxt[0]:
                    return self.value(nxt[1], ctx, mode, depth + 1)
                return Ctl()
            if mode == "redirect" and text == "/" and nxt and nxt[0]:
                inner = self.value(nxt[1], ctx, mode, depth + 1)
                return inner if inner.level == FULL else Ctl()
            return Ctl()  # a fixed path, folder or host prefix
        first = self.value(text, ctx, mode, depth + 1)
        if first.level == FULL:
            return first
        if mode == "redirect" and nxt and nxt[0] and _ORIGIN_RE.search(_norm(text)):
            second = self.value(nxt[1], ctx, mode, depth + 1)
            if second.level == FULL:
                return Ctl(ORIGIN_CONCAT, second.source, second.names)
        return Ctl()

    def _value_call(self, callee: str, args: list[str], ctx: Ctx, mode: str, depth: int) -> Ctl:
        bare = callee[4:].strip() if callee.startswith("new ") else callee
        if bare in {"URL", "URL.parse"} and args:
            first = self.value(args[0], ctx, mode, depth + 1)
            if first.level == FULL:
                return first
            if len(args) > 1 and mode == "url" and _is_string_literal(_norm(args[0])):
                return self.value(args[1], ctx, mode, depth + 1)
            return Ctl()
        if callee.startswith("new "):
            return Ctl()
        if bare in _PASS_FUNCS and args:
            return self.value(args[0], ctx, mode, depth + 1)
        member = _member(bare)
        if member is None or member[1].startswith("["):
            return Ctl()
        receiver, method = member
        if method in {"get", "getAll"} and self.source_obj(receiver, ctx, depth + 1):
            key = re.fullmatch(r"\s*['\"`]([\w.-]+)['\"`]\s*", args[0]) if args else None
            return Ctl(FULL, ctx.src(), {receiver.split(".")[0]}, {key.group(1)} if key else set())
        if method in _PASS_METHODS:
            return self.value(receiver, ctx, mode, depth + 1)
        if method in {"parse", "parseAsync"} and args:
            return self.value(args[0], ctx, mode, depth + 1)
        return Ctl()

    def _value_name(self, name: str, ctx: Ctx, mode: str, depth: int) -> Ctl:
        decl = _lookup(ctx, name)
        if decl is not None:
            here = ctx.at(decl.rhs_start)
            rhs = _norm(decl.rhs)
            if _DB_READ_RE.search(rhs) or re.search(r"\.storage\s*\.\s*from\(", rhs):
                return Ctl()
            if decl.lhs.strip()[0] in "{[":
                if self.source_obj(decl.rhs, here, depth + 1):
                    return Ctl(FULL, here.src(), {name})
                inner = self.value(decl.rhs, here, mode, depth + 1)
                if inner.level != FULL:
                    return Ctl()
                return Ctl(FULL, inner.source, inner.names | {name}, inner.keys)
            inner = self.value(decl.rhs, here, mode, depth + 1)
            inner.names.add(name)
            return inner
        bound = _binding(ctx, name)
        if bound is not None:
            here = ctx.at(bound[1])
            inner = self.value(bound[0], here, mode, depth + 1)
            if inner.level == FULL:
                return Ctl(FULL, inner.source, inner.names | {name}, inner.keys)
            if self.source_obj(bound[0], here, depth + 1):
                return Ctl(FULL, here.src(), {name})
            return Ctl()
        owner = _param_owner(ctx, name)
        if owner is None:
            return Ctl()
        if owner.key == self.entry.key:
            # A server action's arguments come straight from the client. For a redirect that only
            # matters when a victim's own browser sends them, which is the form-field case below.
            if self.entry_kind == "action" and mode != "redirect":
                return Ctl(FULL, (owner.file, owner.line), {name})
            return Ctl()
        if any(f.key == owner.key for f in self.flow.functions):
            return self._helper_arg(owner, name, depth, mode)
        return Ctl()


_SERVER_KINDS = {"route", "action", "pages-api", "server-component", "edge-function"}
_SHARED_SECRET_RE = re.compile(
    r"(?:!==?|===?)\s*`?(?:Bearer\s*)?(?:\$\{\s*)?(?:Deno\.env\.get\(\s*['\"]|process\.env\.)\w*(?:SECRET|TOKEN)|"
    r"(?:Deno\.env\.get\(\s*['\"]|process\.env\.)\w*(?:SECRET|TOKEN)\w*['\"]?\s*\)?\s*`?\s*(?:!==?|===?)|"
    r"constructEvent(?:Async)?\s*\(|timingSafeEqual|verifyWebhook\w*\s*\(|verifySignature\s*\(",
    re.I,
)


def _trusted_caller(project: Project, flow: Flow) -> bool:
    """Only a caller holding a shared secret or a webhook signature can reach this flow."""
    return bool(flow.signature_checks) or bool(_SHARED_SECRET_RE.search(_flow_raw(project, flow)))


def _flow_raw(project: Project, flow: Flow) -> str:
    chunks = []
    for fn in flow.functions:
        sf = project.file_for(fn)
        chunks.append(sf.raw[fn.body_offset : fn.body_offset + len(fn.body)])
    return "\n".join(chunks)


def _call_args(sf: SourceFile, fn: FunctionDef, open_idx: int) -> list[str]:
    close = match_bracket(fn.body, open_idx)
    if close == -1:
        return []
    return split_top_level(sf.raw[fn.body_offset + open_idx + 1 : fn.body_offset + close])


def _trail(flow: Flow) -> str:
    return " → ".join(f"{file}:{line} `{name}()`" for file, line, name in flow.trail)


def _sinks(project: Project, flow: Flow, regex: re.Pattern[str]) -> list[tuple[FunctionDef, SourceFile, re.Match[str]]]:
    found = []
    for fn in flow.functions:
        sf = project.file_for(fn)
        if sf.is_client:
            continue
        for m in regex.finditer(fn.body):
            # Skip matches that belong to a nested function walked on its own.
            if _enclosing(sf, fn.body_offset + m.start())[0].key == fn.key or not any(
                f.key == _enclosing(sf, fn.body_offset + m.start())[0].key for f in flow.functions
            ):
                found.append((fn, sf, m))
    return found


# -- VS-SSRF-001 ------------------------------------------------------------------------------

_FETCH_RE = re.compile(
    r"(?<![\w$.])(?:fetch|globalThis\.fetch|got|ky|\$fetch|ofetch|axios)\s*\(|"
    r"(?<![\w$.])(?:axios|got|ky|undici|needle|superagent)\s*\.\s*(?:get|post|put|patch|delete|head|request|stream)\s*\("
)
_HOST_CHECK_RE = re.compile(
    r"\.(?:hostname|host|origin)\b\s*(?:===|!==|==|!=)|(?:===|!==|==|!=)\s*[\w$.?]*\.(?:hostname|host|origin)\b|"
    r"\.(?:has|includes|endsWith|startsWith|some|test)\(\s*[^)]*\.(?:hostname|host|origin)\b|"
    r"\.(?:hostname|host|origin)\s*\.\s*(?:endsWith|startsWith)\(|"
    r"\b[\w$]*(?:allowed|Allowed|ALLOWED|allowlist|Allowlist|ALLOWLIST|whitelist|Whitelist|WHITELIST|"
    r"blocklist|denylist|isPrivate|isPublic|PRIVATE_|privateIp|PrivateIp|ssrf|SSRF)[\w$]*|"
    r"\bstartsWith\(\s*(?:['\"`]https?://[^'\"`]+['\"`]|[\w$.]*(?:URL|Url|ORIGIN|Origin|BASE|Base)\b)|"
    r"\b(?:is|assert|ensure|validate|check|verify)\w*(?:Url|URL|Host|Domain|Origin)\w*\s*\(|\bsafe\w*(?:Url|URL|Fetch)\w*\s*\(|"
    r"\bipaddr\b|\bdns\s*\.\s*(?:lookup|resolve)|\bisIP(?:v4|v6)?\s*\("
)


def check_ssrf(project: Project, flows: list[Flow], decls: _Decls) -> list[Finding]:
    findings: list[Finding] = []
    seen: set[tuple[str, int]] = set()
    for flow in flows:
        if project.files[flow.entry.file].kind not in _SERVER_KINDS or _trusted_caller(project, flow):
            continue
        control = _Control(project, decls, flow)
        flow_text = _flow_raw(project, flow)
        if _HOST_CHECK_RE.search(flow_text):
            continue
        for fn, sf, m in _sinks(project, flow, _FETCH_RE):
            args = _call_args(sf, fn, m.end() - 1)
            if not args:
                continue
            target = args[0]
            if target.startswith("{"):
                url = re.search(r"(?<![\w$])url\s*:\s*([^,}]+)", target)
                if not url:
                    continue
                target = url.group(1)
            ctl = control.value(target, control.ctx(fn, m.start()), "url")
            line = sf.lines.line_of(fn.body_offset + m.start())
            if ctl.level != FULL or (sf.rel, line) in seen:
                continue
            seen.add((sf.rel, line))
            after = sf.raw[fn.body_offset + m.end() : fn.body_offset + len(fn.body)]
            echoed = bool(
                re.search(r"\.(?:text|json|arrayBuffer|blob)\(\s*\)|\.body\b", after)
                and re.search(r"\breturn\b|Response\.json|new\s+Response|NextResponse", after)
            )
            locations = [Location(sf.rel, line, "outbound request")]
            if ctl.source and ctl.source != (sf.rel, line):
                locations.append(Location(ctl.source[0], ctl.source[1], "URL from the request"))
            evidence = [
                f"Call path: {_trail(flow)}.",
                f"{sf.rel}:{line} requests `{' '.join(target.split())[:80]}`, a URL the caller supplies"
                + (f" (read at {ctl.source[0]}:{ctl.source[1]})." if ctl.source else "."),
                "No check of the URL's host against an allowlist or a fixed origin was found on the path.",
            ]
            if echoed:
                evidence.append("The upstream response is read and sent back to the caller.")
            findings.append(
                make(
                    "VS-SSRF-001",
                    locations,
                    evidence,
                    classification="Likely",
                    confidence="high" if echoed else "medium",
                    preconditions=[
                        "The server can reach internal addresses or a cloud metadata endpoint "
                        "(no egress proxy blocks private ranges).",
                    ]
                    + (["The attacker has any valid account."] if flow.authenticated else []),
                )
            )
    return findings


# -- VS-REDIRECT-001 ----------------------------------------------------------------------------

_REDIRECT_RE = re.compile(
    r"(?<![\w$.])(?:redirect|permanentRedirect)\s*\(|"
    r"\b(?:NextResponse|Response)\s*\.\s*redirect\s*\(|"
    r"(?<![\w$])res\s*\.\s*redirect\s*\("
)
_STRONG_REDIRECT_CHECK_RE = re.compile(
    r"(['\"`])//\1|(['\"`])/\\\\\2|"  # a '//' or '/\\' literal the value is tested against
    r"[\w$]\s*\[\s*1\s*\]\s*(?:===|!==|==|!=)|charAt\(\s*1\s*\)|"
    r"/\^\\/(?:\(\?!|\[\^)|"  # a regex such as /^\/(?!\/)/ or /^\/[^/\\]/
    r"\.(?:origin|host|hostname)\b\s*(?:===|!==|==|!=)|(?:===|!==|==|!=)\s*[\w$.?()]*\.(?:origin|host|hostname)\b|"
    r"\b(?:ALLOWED|SAFE)_[A-Z_]+\b|\b(?:allowed|safe)(?:Paths|Redirects|Hosts|Origins|Urls|URLs|Routes|Next)\b|"
    r"\bis(?:Safe|Valid|Allowed|Internal|Relative|Local|SameOrigin)\w*\s*\(|"
    r"\b(?:safe|sanitize|validate|getSafe|toSafe|ensureSafe|ensureRelative)\w*(?:Redirect|Url|URL|Path|Next|Return|Target|Destination|Callback)\w*\s*\("
)
_WEAK_REDIRECT_CHECK_RE = re.compile(r"startsWith\(\s*['\"`]/['\"`]\s*\)|\[\s*0\s*\]\s*[!=]==?\s*['\"`]/|charAt\(\s*0")


def _form_mirroring_query(project: Project, keys: set[str]) -> Location | None:
    """A form field named like one of ``keys`` in a page or component that reads the query string."""
    for sf in project.files.values():
        if not re.search(r"\bsearchParams\b|useSearchParams\s*\(", sf.text):
            continue
        for key in keys:
            m = re.search(rf"\bname\s*=\s*(?:['\"]|\{{\s*['\"`]){re.escape(key)}['\"`]", sf.raw)
            if m:
                return Location(sf.rel, sf.lines.line_of(m.start()), "form field filled from the URL")
    return None


def check_redirects(project: Project, flows: list[Flow], decls: _Decls) -> list[Finding]:
    findings: list[Finding] = []
    seen: set[tuple[str, int]] = set()
    for flow in flows:
        if project.files[flow.entry.file].kind not in _SERVER_KINDS:
            continue
        flow_text = _flow_raw(project, flow)
        if _STRONG_REDIRECT_CHECK_RE.search(flow_text):
            continue
        weak = bool(_WEAK_REDIRECT_CHECK_RE.search(flow_text))
        control = _Control(project, decls, flow)
        for fn, sf, m in _sinks(project, flow, _REDIRECT_RE):
            args = _call_args(sf, fn, m.end() - 1)
            if not args:
                continue
            target = args[1] if re.fullmatch(r"\d{3}", args[0].strip()) and len(args) > 1 else args[0]
            ctl = control.value(target, control.ctx(fn, m.start()), "redirect")
            if ctl.level == NONE:
                continue
            # NextResponse.redirect() needs an absolute URL, so a value that must start with "/" throws;
            # and `${origin}${next}` with a leading "/" stays on this site.
            needs_absolute = "Response" in m.group(0) and not re.match(r"(?:new\s+URL|URL\.parse)\s*\(", _norm(target))
            if weak and (ctl.level == ORIGIN_CONCAT or needs_absolute):
                continue
            form: Location | None = None
            if control.entry_kind == "action":
                # A server action only runs from this site's own pages, so the value must reach the
                # form from the URL: a field filled from the query string.
                form = _form_mirroring_query(project, ctl.keys)
                if form is None:
                    continue
            line = sf.lines.line_of(fn.body_offset + m.start())
            if (sf.rel, line) in seen:
                continue
            seen.add((sf.rel, line))
            locations = [Location(sf.rel, line, "redirect")]
            if ctl.source and ctl.source != (sf.rel, line):
                locations.append(Location(ctl.source[0], ctl.source[1], "target from the request"))
            evidence = [
                f"{sf.rel}:{line} redirects to `{' '.join(target.split())[:80]}`, built from a request value"
                + (f" read at {ctl.source[0]}:{ctl.source[1]}." if ctl.source else "."),
            ]
            if weak:
                evidence.append(
                    "The only check is that the value starts with `/`; `//evil.example` and "
                    "`/\\evil.example` pass it and still leave the site."
                )
            elif ctl.level == ORIGIN_CONCAT:
                evidence.append(
                    "The value is appended to the site origin unchecked, so `@evil.example` or "
                    "`.evil.example` turns the result into another host."
                )
            else:
                evidence.append("No check limits the target to this site's own paths.")
            if form is not None:
                locations.append(form)
                evidence.append(f"{form.file}:{form.line} fills that form field from the page's query string.")
            findings.append(
                make(
                    "VS-REDIRECT-001",
                    locations,
                    evidence,
                    classification="Likely",
                    confidence="medium" if ctl.level == ORIGIN_CONCAT else "high",
                    preconditions=["The victim follows a link to this route that the attacker crafted."],
                )
            )
    return findings


# -- VS-STORAGE-002 -----------------------------------------------------------------------------

_SIGN_RE = re.compile(r"\.\s*(createSignedUrls?|download)\s*\(")
_STORAGE_CLIENT_RE = re.compile(r"([\w$]+)\s*(\(\s*\))?\s*\.\s*storage\s*\.\s*from\s*\(")
_ADMIN_NAME_RE = re.compile(r"(?i)admin|service")


def _storage_client(fn: FunctionDef, sink: int, ctx: Ctx) -> tuple[str, bool] | None:
    """The client a storage call is made with, and whether it is called inline (`admin().storage`)."""
    stmt = fn.body.rfind(";", 0, sink) + 1
    blank = fn.body.rfind("\n\n", 0, sink)
    prefix = fn.body[max(stmt, blank, 0) : sink]
    found = list(_STORAGE_CLIENT_RE.finditer(prefix))
    if found:
        return found[-1].group(1), bool(found[-1].group(2))
    # `const bucket = admin.storage.from('docs')` then `bucket.createSignedUrl(...)`.
    recv = re.search(r"([\w$]+)\s*$", fn.body[:sink])
    if not recv:
        return None
    decl = _lookup(ctx, recv.group(1))
    if decl is None:
        return None
    found = list(_STORAGE_CLIENT_RE.finditer(decl.rhs))
    return (found[-1].group(1), bool(found[-1].group(2))) if found else None


def _is_admin_client(project: Project, tracer: Tracer, ctx: Ctx, name: str, called: bool) -> bool:
    sf = ctx.sf
    if called:
        fn = project.resolve_function(sf, name)
        return fn is not None and tracer.is_admin_factory(fn)
    if name in tracer.admin_names_in_scope(sf):
        return True
    decl = _lookup(ctx, name)
    if decl is not None:
        call = re.search(r"(?:await\s+)?([\w$]+)\s*\(([^;]*)", decl.rhs)
        if call is None:
            return False
        fn = project.resolve_function(sf, call.group(1))
        if fn is not None:
            return tracer.is_admin_factory(fn)
        return call.group(1) in {"createClient", "createServerClient"} and bool(SERVICE_KEY_RE.search(call.group(2)))
    if _param_owner(ctx, name) is not None:
        return False
    return bool(_ADMIN_NAME_RE.search(name))


def _path_checked(names: set[str], text: str) -> bool:
    for n in names:
        q = re.escape(n)
        if re.search(
            rf"(?<![\w$.]){q}\b[\w$.?]*\s*(?:===|!==|==|!=)|(?:===|!==|==|!=)\s*{q}\b|"
            rf"(?<![\w$.]){q}\b[\w$.?]*\.\s*(?:startsWith|includes)\(|\.(?:includes|has)\(\s*{q}\b",
            text,
        ):
            return True
    return False


def check_signed_urls(project: Project, flows: list[Flow], decls: _Decls) -> list[Finding]:
    findings: list[Finding] = []
    seen: set[tuple[str, int]] = set()
    tracer = Tracer(project)
    for flow in flows:
        if project.files[flow.entry.file].kind not in _SERVER_KINDS or _trusted_caller(project, flow):
            continue
        control = _Control(project, decls, flow)
        flow_text = _flow_raw(project, flow)
        for fn, sf, m in _sinks(project, flow, _SIGN_RE):
            ctx = control.ctx(fn, m.start())
            client = _storage_client(fn, m.start(), ctx)
            if client is None or not _is_admin_client(project, tracer, ctx, *client):
                continue
            args = _call_args(sf, fn, m.end() - 1)
            if not args:
                continue
            ctl = control.value(args[0], ctx, "path")
            if ctl.level != FULL or _path_checked(ctl.names, flow_text):
                continue
            line = sf.lines.line_of(fn.body_offset + m.start())
            if (sf.rel, line) in seen:
                continue
            seen.add((sf.rel, line))
            method = m.group(1)
            locations = [Location(sf.rel, line, f"{method}() with the service role")]
            if ctl.source and ctl.source != (sf.rel, line):
                locations.append(Location(ctl.source[0], ctl.source[1], "path from the request"))
            record_lookup = bool(flow.ownership_checks or any(q.tainted_filters for q in flow.queries))
            evidence = [
                f"Call path: {_trail(flow)}.",
                f"{sf.rel}:{line} calls storage `{method}()` with a service-role client (`{client[0]}`) for "
                f"`{' '.join(args[0].split())[:80]}`, a path taken from the request"
                + (f" (read at {ctl.source[0]}:{ctl.source[1]})." if ctl.source else "."),
                "The path is not read from a database row and is not compared with anything the caller owns.",
            ]
            if record_lookup:
                evidence.append("A record is looked up on this call path, but the file path is not taken from it.")
            findings.append(
                make(
                    "VS-STORAGE-002",
                    locations,
                    evidence,
                    classification="Likely",
                    confidence="high" if flow.authenticated or record_lookup else "medium",
                    severity=None if flow.authenticated else "critical",
                    preconditions=["The attacker knows or can guess another user's file path."]
                    + (["The attacker has any valid account."] if flow.authenticated else []),
                )
            )
    return findings


def check_web(project: Project, flows: list[Flow]) -> list[Finding]:
    """VS-XSS-001, VS-SSRF-001, VS-REDIRECT-001 and VS-STORAGE-002."""
    decls = _Decls()
    findings: list[Finding] = []
    findings += check_xss(project, decls)
    findings += check_ssrf(project, flows, decls)
    findings += check_redirects(project, flows, decls)
    findings += check_signed_urls(project, flows, decls)
    return findings
