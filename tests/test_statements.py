"""Statement boundaries in code written with and without semicolons."""

from __future__ import annotations

import unittest

from tests.helpers import ROOT  # noqa: F401  (puts scripts/ on sys.path)
from vibeshield.flow import iter_assignments
from vibeshield.textutil import statement_end, strip_js


def rhs_of(src: str) -> dict[str, str]:
    body = strip_js(src)
    return {a.lhs.strip(): " ".join(a.rhs.split()) for a in iter_assignments(body)}


class StatementEndTest(unittest.TestCase):
    def test_semicolons(self) -> None:
        src = "const a = f(x); const b = g();"
        self.assertEqual(src[: statement_end(src, 10)], "const a = f(x)")

    def test_newline_ends_statement_without_semicolon(self) -> None:
        got = rhs_of("const { id } = await params\nconst admin = createAdminClient()\n")
        self.assertEqual(got["{ id }"], "await params")
        self.assertEqual(got["admin"], "createAdminClient()")

    def test_method_chain_on_next_lines_continues(self) -> None:
        got = rhs_of("const { data } = await admin\n  .from('notes')\n  .eq('id', id)\nreturn data\n")
        self.assertEqual(got["{ data }"], "await admin .from('notes') .eq('id', id)")

    def test_multiline_destructure_and_call(self) -> None:
        src = "const {\n  data: { user },\n} = await supabase.auth.getUser()\nconst x = 1\n"
        got = rhs_of(src)
        self.assertEqual(got["x"], "1")
        self.assertIn("auth.getUser()", next(v for k, v in got.items() if "user" in k))

    def test_operator_at_line_end_continues(self) -> None:
        got = rhs_of("const ok =\n  a &&\n  b\nconst next = 2\n")
        self.assertEqual(got["ok"], "a && b")
        self.assertEqual(got["next"], "2")

    def test_ternary_on_next_line_continues(self) -> None:
        got = rhs_of("const v = cond\n  ? one\n  : two\nfoo()\n")
        self.assertEqual(got["v"], "cond ? one : two")

    def test_closing_brace_ends_statement(self) -> None:
        got = rhs_of("function f() {\n  const v = 1 }\n")
        self.assertEqual(got["v"], "1")

    def test_brackets_inside_strings_are_ignored(self) -> None:
        got = rhs_of("const s = 'a ) b'\nconst t = 2\n")
        self.assertEqual(got["t"], "2")


if __name__ == "__main__":
    unittest.main()
