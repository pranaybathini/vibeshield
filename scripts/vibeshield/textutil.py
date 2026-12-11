"""Small helpers for comment-stripping and balanced-bracket scanning.

The parsers in VibeShield are deliberately lightweight: they work on text with
comments blanked out (same length as the original, so offsets and line numbers
stay valid) instead of building a full AST. See docs/limitations.md.
"""

from __future__ import annotations

import bisect

_NEUTRALISE = set("{}()[];")


def strip_js(src: str) -> str:
    """Blank out comments and neutralise brackets inside string literals."""
    out = list(src)
    i, n = 0, len(src)
    while i < n:
        c = src[i]
        if c == "/" and i + 1 < n and src[i + 1] == "/":
            j = src.find("\n", i)
            j = n if j == -1 else j
            for k in range(i, j):
                out[k] = " "
            i = j
            continue
        if c == "/" and i + 1 < n and src[i + 1] == "*":
            j = src.find("*/", i + 2)
            j = n if j == -1 else j + 2
            for k in range(i, j):
                if src[k] != "\n":
                    out[k] = " "
            i = j
            continue
        if c in "'\"`":
            j = i + 1
            while j < n and src[j] != c:
                if src[j] == "\\":
                    j += 1
                elif c != "`" and src[j] == "\n":
                    break
                j += 1
            for k in range(i + 1, min(j, n)):
                if src[k] in _NEUTRALISE:
                    out[k] = " "
            i = j + 1
            continue
        i += 1
    return "".join(out)


def strip_sql(src: str) -> str:
    """Blank out SQL comments, keeping offsets stable."""
    out = list(src)
    i, n = 0, len(src)
    in_quote = False
    while i < n:
        c = src[i]
        if in_quote:
            if c == "'":
                in_quote = False
            i += 1
            continue
        if c == "'":
            in_quote = True
            i += 1
            continue
        if c == "-" and i + 1 < n and src[i + 1] == "-":
            j = src.find("\n", i)
            j = n if j == -1 else j
            for k in range(i, j):
                out[k] = " "
            i = j
            continue
        if c == "/" and i + 1 < n and src[i + 1] == "*":
            j = src.find("*/", i + 2)
            j = n if j == -1 else j + 2
            for k in range(i, j):
                if src[k] != "\n":
                    out[k] = " "
            i = j
            continue
        i += 1
    return "".join(out)


class LineIndex:
    """Maps character offsets to 1-based line numbers."""

    def __init__(self, text: str) -> None:
        self._starts = [0] + [i + 1 for i, ch in enumerate(text) if ch == "\n"]
        self._lines = text.splitlines()

    def line_of(self, offset: int) -> int:
        return bisect.bisect_right(self._starts, offset)

    def text_of(self, line: int) -> str:
        if 1 <= line <= len(self._lines):
            return self._lines[line - 1].strip()
        return ""


def match_bracket(text: str, start: int, open_ch: str = "(", close_ch: str = ")") -> int:
    """Return the index of the bracket closing the one at ``start`` (or -1)."""
    depth = 0
    for i in range(start, len(text)):
        ch = text[i]
        if ch == open_ch:
            depth += 1
        elif ch == close_ch:
            depth -= 1
            if depth == 0:
                return i
    return -1


_CONTINUES_BEFORE = tuple("=([{,+-*/%&|?:<>!.")
_CONTINUES_AFTER = tuple(".?:+*/%&|,=")


def statement_end(text: str, start: int) -> int:
    """Index just past the statement that starts at ``start``.

    Works with and without semicolons: a newline ends the statement unless it
    sits inside brackets, the line ends with an operator, or the next line
    continues it (``.from(...)`` chains, ternaries, ``&&``). Expects text from
    ``strip_js`` so brackets inside strings are already neutralised.
    """
    depth = 0
    i, n = start, len(text)
    while i < n:
        ch = text[i]
        if ch in "([{":
            depth += 1
        elif ch in ")]}":
            if depth == 0:
                return i
            depth -= 1
        elif ch == ";" and depth == 0:
            return i
        elif ch == "\n" and depth == 0:
            before = text[start:i].rstrip()
            after = text[i:].lstrip()
            if before and (before.endswith(_CONTINUES_BEFORE) or before.endswith("=>")):
                i += 1
                continue
            if after.startswith(_CONTINUES_AFTER) and not after.startswith(("=>", "==")):
                i += 1
                continue
            if after.startswith("=") and not after.startswith("=="):
                i += 1
                continue
            return i
        i += 1
    return n


def split_top_level(text: str, sep: str = ",") -> list[str]:
    """Split on ``sep`` where it is not nested inside brackets."""
    parts: list[str] = []
    depth = 0
    current: list[str] = []
    for ch in text:
        if ch in "([{<":
            depth += 1
        elif ch in ")]}>":
            depth = max(depth - 1, 0)
        if ch == sep and depth == 0:
            parts.append("".join(current))
            current = []
            continue
        current.append(ch)
    tail = "".join(current)
    if tail.strip():
        parts.append(tail)
    return [p.strip() for p in parts if p.strip()]


def redact(value: str, keep: int = 6) -> str:
    if len(value) <= keep * 2:
        return "*" * len(value)
    return f"{value[:keep]}…{'*' * 8}"
