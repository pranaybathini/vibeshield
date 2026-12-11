from __future__ import annotations

import unittest
from pathlib import Path

from tests.helpers import make_tree
from vibeshield.jsmodel import load_project, param_names
from vibeshield.textutil import strip_js


class JsModelTest(unittest.TestCase):
    def test_strip_keeps_offsets_and_string_contents(self) -> None:
        src = "const a = '{x}'; // hidden ( \nfoo('bar')"
        out = strip_js(src)
        self.assertEqual(len(out), len(src))
        self.assertIn("'bar'", out)
        self.assertNotIn("hidden", out)
        self.assertNotIn("{x}", out)

    def test_param_names(self) -> None:
        self.assertEqual(
            param_names("_req: Request, { params }: { params: Promise<{ id: string }> }"), ["_req", "params"]
        )
        self.assertEqual(param_names("{ id: bookingId, ...rest }"), ["bookingId", "rest"])
        self.assertEqual(param_names("formData: FormData"), ["formData"])

    def test_functions_imports_and_kinds(self) -> None:
        tmp = make_tree(
            {
                "app/api/x/[id]/route.ts": """
                import { helper } from '@/lib/helper';
                export async function GET(req: Request, { params }: { params: Promise<{ id: string }> }): Promise<Response> {
                  return helper(params);
                }
                export const DELETE = async (req: Request) => {
                  return new Response(null);
                };
                """,
                "lib/helper.ts": "export function helper(p: unknown) { return Response.json(p); }\n",
                "app/page.tsx": "'use client';\nexport default function Page() { return null; }\n",
            }
        )
        root = Path(tmp.name)
        project = load_project(root, sorted(root.rglob("*.ts*")))
        route = project.files["app/api/x/[id]/route.ts"]
        self.assertEqual(route.kind, "route")
        self.assertEqual({f.name for f in route.functions if f.exported}, {"GET", "DELETE"})
        self.assertEqual(project.files["app/page.tsx"].kind, "client")
        target = project.resolve_function(route, "helper")
        assert target is not None
        self.assertEqual(target.file, "lib/helper.ts")
        tmp.cleanup()


if __name__ == "__main__":
    unittest.main()
