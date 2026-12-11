"""Lightweight model of a Next.js codebase: files, imports and functions.

This is a text-level parser, not a TypeScript compiler. It is good enough to
follow the common shapes of App Router route handlers, server actions and the
helper modules they call, and it says so in the report when it cannot.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from pathlib import Path

from vibeshield.textutil import LineIndex, match_bracket, split_top_level, strip_js

JS_EXTENSIONS = (".ts", ".tsx", ".js", ".jsx", ".mjs", ".cjs")
HTTP_METHODS = {"GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS"}

_IMPORT_RE = re.compile(
    r"import\s+(?:type\s+)?(?:(\w+)\s*,?\s*)?(?:\{([^}]*)\})?\s*(?:\*\s+as\s+(\w+)\s*)?"
    r"from\s*['\"]([^'\"]+)['\"]"
)
_SIDE_IMPORT_RE = re.compile(r"import\s*['\"]([^'\"]+)['\"]")
_FUNC_RE = re.compile(
    r"(?P<export>export\s+(?:default\s+)?)?(?:async\s+)?function\s*\*?\s*(?P<name>\w+)\s*"
    r"(?:<[^>()]*>)?\s*\("
)
_ARROW_RE = re.compile(r"(?P<export>export\s+)?(?:const|let)\s+(?P<name>\w+)\s*(?::[^=;]+)?=\s*(?:async\s*)?\(")
# Deno.serve(async (req) => {...}) / serve(handler) in a Supabase Edge Function.
_SERVE_RE = re.compile(r"(?<![\w.])(?:Deno\.)?serve\s*\(\s*")
_DIRECTIVE_RE = re.compile(r"^\s*(?:['\"]use (client|server)['\"])")


@dataclass
class FunctionDef:
    name: str
    file: str
    params: list[str]
    body: str
    body_offset: int
    line: int
    exported: bool
    default_export: bool = False

    @property
    def key(self) -> str:
        return f"{self.file}#{self.name}@{self.line}"


@dataclass
class SourceFile:
    path: Path
    rel: str
    raw: str
    text: str
    lines: LineIndex
    directive: str | None
    imports: dict[str, tuple[str, str]] = field(default_factory=dict)
    side_imports: list[str] = field(default_factory=list)
    functions: list[FunctionDef] = field(default_factory=list)

    @property
    def is_client(self) -> bool:
        return self.directive == "client"

    @property
    def is_server_action_module(self) -> bool:
        return self.directive == "server"

    @property
    def server_only(self) -> bool:
        return "server-only" in self.side_imports

    @property
    def kind(self) -> str:
        rel = self.rel
        name = rel.rsplit("/", 1)[-1]
        if re.search(r"(^|/)supabase/functions/(?!_shared/)[^/]+/index\.(t|j)sx?$", rel):
            return "edge-function"
        if re.search(r"(^|/)app/(.+/)?route\.(t|j)sx?$", rel):
            return "route"
        if re.search(r"(^|/)pages/api/", rel):
            return "pages-api"
        if re.match(r"^(src/)?middleware\.(t|j)s$", rel):
            return "middleware"
        if self.is_server_action_module:
            return "action"
        if self.is_client:
            return "client"
        if re.search(r"(^|/)app/", rel) and name.split(".")[0] in {"page", "layout"}:
            return "server-component"
        return "module"

    def exported(self, name: str) -> FunctionDef | None:
        for fn in self.functions:
            if fn.exported and (fn.name == name or (name == "default" and fn.default_export)):
                return fn
        return None

    def local(self, name: str) -> FunctionDef | None:
        for fn in self.functions:
            if fn.name == name:
                return fn
        return None


def param_names(params: str) -> list[str]:
    names: list[str] = []
    for part in split_top_level(params):
        part = part.strip()
        if part.startswith("{"):
            end = match_bracket(part, 0, "{", "}")
            inner = part[1:end] if end != -1 else part[1:]
            for item in split_top_level(inner):
                item = item.split("=")[0]
                alias = item.split(":")
                names.append((alias[1] if len(alias) > 1 else alias[0]).strip().lstrip("."))
        else:
            name = re.match(r"\.{0,3}(\w+)", part)
            if name:
                names.append(name.group(1))
    return [n for n in names if re.fullmatch(r"\w+", n)]


def _body_start(text: str, pos: int, arrow: bool) -> tuple[int, bool]:
    """Find where a function body starts after its parameter list.

    Returns (index, is_block). For an expression-bodied arrow function the
    index points at the start of the expression.
    """
    i = pos
    n = len(text)
    angle = 0
    paren = 0
    seen_arrow = not arrow
    while i < n:
        ch = text[i]
        if arrow and not seen_arrow and text.startswith("=>", i):
            seen_arrow = True
            i += 2
            while i < n and text[i].isspace():
                i += 1
            if i < n and text[i] == "{":
                return i, True
            return i, False
        if ch == "<":
            angle += 1
        elif ch == ">" and not (i > 0 and text[i - 1] == "="):
            angle = max(angle - 1, 0)
        elif ch == "(":
            paren += 1
        elif ch == ")":
            paren -= 1
        elif ch == "{" and angle == 0 and paren == 0 and seen_arrow:
            return i, True
        elif ch == ";" and angle == 0 and paren == 0:
            return -1, False
        i += 1
    return -1, False


def _add_serve_handler(sf: SourceFile, pos: int) -> None:
    """Register the request handler passed to serve() as an exported entry point."""
    text = sf.text
    named = re.match(r"(\w+)\s*[,)]", text[pos:])
    if named:
        for fn in sf.functions:
            if fn.name == named.group(1):
                fn.exported = True
                fn.default_export = True
        return
    head = re.match(r"(?:async\s*)?(?:function\s*\w*\s*)?\(", text[pos:])
    if not head:
        return
    open_paren = pos + head.end() - 1
    close_paren = match_bracket(text, open_paren)
    if close_paren == -1:
        return
    start, is_block = _body_start(text, close_paren + 1, True)
    if start == -1 or not is_block:
        return
    end = match_bracket(text, start, "{", "}")
    if end == -1:
        return
    sf.functions.append(
        FunctionDef(
            name="serve",
            file=sf.rel,
            params=param_names(text[open_paren + 1 : close_paren]),
            body=text[start : end + 1],
            body_offset=start,
            line=sf.lines.line_of(pos),
            exported=True,
            default_export=True,
        )
    )


def _extract_functions(sf: SourceFile) -> None:
    text = sf.text
    candidates: list[tuple[re.Match[str], bool]] = [(m, False) for m in _FUNC_RE.finditer(text)]
    candidates += [(m, True) for m in _ARROW_RE.finditer(text)]
    for m, arrow in candidates:
        open_paren = m.end() - 1
        close_paren = match_bracket(text, open_paren)
        if close_paren == -1:
            continue
        start, is_block = _body_start(text, close_paren + 1, arrow)
        if start == -1:
            continue
        if is_block:
            end = match_bracket(text, start, "{", "}")
            if end == -1:
                continue
            body = text[start : end + 1]
        else:
            end = start
            depth = 0
            while end < len(text):
                ch = text[end]
                if ch in "([{":
                    depth += 1
                elif ch in ")]}":
                    if depth == 0:
                        break
                    depth -= 1
                elif ch in ";\n" and depth == 0:
                    break
                end += 1
            body = text[start:end]
        export = m.group("export") or ""
        sf.functions.append(
            FunctionDef(
                name=m.group("name"),
                file=sf.rel,
                params=param_names(text[open_paren + 1 : close_paren]),
                body=body,
                body_offset=start,
                line=sf.lines.line_of(m.start()),
                exported=bool(export),
                default_export="default" in export,
            )
        )
    for m in _SERVE_RE.finditer(text):
        _add_serve_handler(sf, m.end())
    if re.search(r"export\s+default\s+(\w+)\s*;", text):
        target = re.search(r"export\s+default\s+(\w+)\s*;", text)
        if target:
            for fn in sf.functions:
                if fn.name == target.group(1):
                    fn.exported = True
                    fn.default_export = True
    sf.functions.sort(key=lambda f: f.body_offset)


def parse_source(root: Path, path: Path) -> SourceFile:
    raw = path.read_text(encoding="utf-8", errors="replace")
    text = strip_js(raw)
    directive_match = _DIRECTIVE_RE.match(raw)
    sf = SourceFile(
        path=path,
        rel=path.relative_to(root).as_posix(),
        raw=raw,
        text=text,
        lines=LineIndex(raw),
        directive=directive_match.group(1) if directive_match else None,
    )
    for m in _IMPORT_RE.finditer(raw):
        default, named, namespace, module = m.groups()
        if default:
            sf.imports[default] = (module, "default")
        if namespace:
            sf.imports[namespace] = (module, "*")
        for item in (named or "").split(","):
            item = item.strip()
            if not item or item.startswith("type "):
                continue
            parts = re.split(r"\s+as\s+", item)
            sf.imports[parts[-1].strip()] = (module, parts[0].strip())
    sf.side_imports = _SIDE_IMPORT_RE.findall(raw)
    _extract_functions(sf)
    return sf


@dataclass
class Project:
    root: Path
    files: dict[str, SourceFile] = field(default_factory=dict)

    def resolve_module(self, importer: SourceFile, spec: str) -> SourceFile | None:
        bases: list[Path] = []
        if spec.startswith("."):
            bases.append((importer.path.parent / spec).resolve())
        elif spec.startswith(("@/", "~/")):
            bases.append((self.root / spec[2:]).resolve())
            bases.append((self.root / "src" / spec[2:]).resolve())
        else:
            return None
        for base in bases:
            candidates = [base] + [base.with_name(base.name + ext) for ext in JS_EXTENSIONS]
            candidates += [base / f"index{ext}" for ext in JS_EXTENSIONS]
            for cand in candidates:
                try:
                    rel = cand.relative_to(self.root.resolve()).as_posix()
                except ValueError:
                    continue
                if rel in self.files:
                    return self.files[rel]
        return None

    def resolve_function(self, sf: SourceFile, name: str) -> FunctionDef | None:
        """Resolve a called name to its definition, following local imports."""
        if name in sf.imports:
            module, imported = sf.imports[name]
            target = self.resolve_module(sf, module)
            if target is None:
                return None
            return target.exported(imported)
        return sf.local(name)

    def file_for(self, fn: FunctionDef) -> SourceFile:
        return self.files[fn.file]


def load_project(root: Path, files: list[Path]) -> Project:
    project = Project(root=root.resolve())
    for path in files:
        sf = parse_source(project.root, path.resolve())
        project.files[sf.rel] = sf
    return project
