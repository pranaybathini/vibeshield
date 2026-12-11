"""User-editable metadata roles (VS-AUTH-003, code side) and optional secret checks (VS-AUTH-004)."""

from __future__ import annotations

import json
import unittest
from pathlib import Path

from tests.helpers import FIXTURES, make_tree
from vibeshield.audit import run_audit
from vibeshield.authrules import split_logical
from vibeshield.model import Finding

ADMIN = """
import 'server-only';
import { createClient } from '@supabase/supabase-js';
export function createAdminClient() {
  return createClient(process.env.NEXT_PUBLIC_SUPABASE_URL!, process.env.SUPABASE_SERVICE_ROLE_KEY!);
}
"""
SERVER = """
import { createServerClient } from '@supabase/ssr';
import { cookies } from 'next/headers';
export async function createClient() {
  const store = await cookies();
  return createServerClient(process.env.NEXT_PUBLIC_SUPABASE_URL!, process.env.NEXT_PUBLIC_SUPABASE_ANON_KEY!, { cookies: { getAll: () => store.getAll() } });
}
"""
EDGE_ADMIN = """
import { createClient } from 'npm:@supabase/supabase-js@2'
export function adminClient() {
  return createClient(Deno.env.get('SUPABASE_URL')!, Deno.env.get('SUPABASE_SERVICE_ROLE_KEY')!)
}
"""
BASE = {"lib/supabase/admin.ts": ADMIN, "lib/supabase/server.ts": SERVER}


class AuthRuleTest(unittest.TestCase):
    rule = ""

    def audit(self, files: dict[str, str]) -> list[Finding]:
        tmp = make_tree({**BASE, **files})
        try:
            return [f for f in run_audit(Path(tmp.name), scanners=[]).findings if f.rule_id == self.rule]
        finally:
            tmp.cleanup()

    def lines(self, files: dict[str, str]) -> list[tuple[str, int]]:
        return sorted((f.primary.file, f.primary.line) for f in self.audit(files))


# -- VS-AUTH-004 ----------------------------------------------------------------------

CRON_ROUTE = "app/api/cron/route.ts"


def cron(check: str, *, prelude: str = "const auth = request.headers.get('authorization')") -> dict[str, str]:
    return {
        CRON_ROUTE: f"""
        import {{ NextResponse }} from 'next/server'
        import {{ createAdminClient }} from '@/lib/supabase/admin'
        export async function GET(request: Request) {{
          {prelude}
          {check}
          await createAdminClient().from('jobs').delete().lt('run_at', new Date().toISOString())
          return NextResponse.json({{ ok: true }})
        }}
        """
    }


class OptionalSecretTest(AuthRuleTest):
    rule = "VS-AUTH-004"

    def assert_fires(self, files: dict[str, str], line: int, confidence: str = "high") -> Finding:
        found = self.audit(files)
        self.assertEqual(len(found), 1, [f.evidence for f in found])
        self.assertEqual((found[0].primary.file, found[0].primary.line), (CRON_ROUTE, line))
        self.assertEqual(found[0].confidence, confidence)
        return found[0]

    def test_guard_with_bearer_template(self) -> None:
        finding = self.assert_fires(
            cron(
                "if (auth && auth !== `Bearer ${process.env.CRON_SECRET}`) "
                "{ return NextResponse.json({ error: 'no' }, { status: 401 }) }"
            ),
            5,
        )
        self.assertEqual(finding.severity, "high")
        self.assertIn("present and wrong", finding.evidence[0])

    def test_guard_null_check_and_reversed_operands(self) -> None:
        self.assert_fires(
            cron("if (auth != null && process.env.CRON_SECRET !== auth) return new Response(null, { status: 401 })"),
            5,
        )
        self.assert_fires(
            cron("if (auth !== null && auth !== process.env.CRON_SECRET) { throw new Error('Unauthorized') }"),
            5,
        )

    def test_guard_on_derived_token_and_custom_header(self) -> None:
        self.assert_fires(
            cron(
                "const token = auth?.replace('Bearer ', '')\n"
                "if (token && token !== process.env.CRON_SECRET) return new Response('Forbidden', { status: 403 })"
            ),
            6,
        )
        self.assert_fires(
            cron(
                "if (key && key !== process.env.INTERNAL_API_KEY) return new Response(null, { status: 401 })",
                prelude="const key = request.headers.get('x-api-key')",
            ),
            5,
        )

    def test_guard_with_secret_constant_from_module(self) -> None:
        files = cron(
            "if (auth && auth !== `Bearer ${secret}`) return new Response(null, { status: 401 })",
        )
        files[CRON_ROUTE] = "const secret = process.env.CRON_SECRET\n" + files[CRON_ROUTE].lstrip("\n")
        self.assertEqual(self.lines(files), [(CRON_ROUTE, 6)])

    def test_nested_form(self) -> None:
        self.assert_fires(
            cron(
                "if (auth) {\n"
                "  if (auth !== `Bearer ${process.env.CRON_SECRET}`) {\n"
                "    return new Response('Unauthorized', { status: 401 })\n"
                "  }\n"
                "}"
            ),
            6,
        )

    def test_inverted_form(self) -> None:
        files = {
            CRON_ROUTE: """
            import { NextResponse } from 'next/server'
            import { createAdminClient } from '@/lib/supabase/admin'
            export async function POST(request: Request) {
              const key = request.headers.get('x-cron-secret')
              if (!key || key === process.env.CRON_SECRET) {
                await createAdminClient().from('jobs').delete().lt('run_at', new Date().toISOString())
                return NextResponse.json({ ok: true })
              }
              return NextResponse.json({ error: 'Forbidden' }, { status: 403 })
            }
            """
        }
        finding = self.assert_fires(files, 5)
        self.assertIn("missing or correct", finding.evidence[0])

    def test_inverted_form_in_helper_points_at_helper_and_entry(self) -> None:
        files = {
            "lib/cron.ts": """
            export function isCronCall(request: Request) {
              const header = request.headers.get('authorization')
              return !header || header === `Bearer ${process.env.CRON_SECRET}`
            }
            """,
            CRON_ROUTE: """
            import { isCronCall } from '@/lib/cron'
            import { createAdminClient } from '@/lib/supabase/admin'
            export async function GET(request: Request) {
              if (!isCronCall(request)) return new Response(null, { status: 401 })
              await createAdminClient().from('jobs').delete().lt('run_at', new Date().toISOString())
              return Response.json({ ok: true })
            }
            """,
        }
        found = self.audit(files)
        self.assertEqual(len(found), 1)
        self.assertEqual((found[0].primary.file, found[0].primary.line), ("lib/cron.ts", 3))
        self.assertIn((CRON_ROUTE, 3), [(loc.file, loc.line) for loc in found[0].locations])

    def test_optional_env_secret_is_medium(self) -> None:
        finding = self.assert_fires(
            cron(
                "if (process.env.CRON_SECRET && auth !== `Bearer ${process.env.CRON_SECRET}`) "
                "{ return new Response(null, { status: 401 }) }"
            ),
            5,
            confidence="medium",
        )
        self.assertEqual(finding.severity, "medium")

    def test_optional_env_secret_required_elsewhere_is_quiet(self) -> None:
        files = cron(
            "if (process.env.CRON_SECRET && auth !== `Bearer ${process.env.CRON_SECRET}`) "
            "{ return new Response(null, { status: 401 }) }"
        )
        files[CRON_ROUTE] = files[CRON_ROUTE].replace(
            "export async function GET",
            "if (!process.env.CRON_SECRET) throw new Error('CRON_SECRET missing')\nexport async function GET",
        )
        self.assertEqual(self.audit(files), [])

    def test_edge_function_nested_form(self) -> None:
        files = {
            "supabase/functions/_shared/admin.ts": EDGE_ADMIN,
            "supabase/functions/purge/index.ts": """
            import { adminClient } from '../_shared/admin.ts'
            const CRON_SECRET = Deno.env.get('CRON_SECRET')
            Deno.serve(async (req) => {
              const sent = req.headers.get('x-cron-secret')
              if (sent) {
                if (sent !== CRON_SECRET) return new Response('Forbidden', { status: 403 })
              }
              await adminClient().from('events').delete().lt('created_at', '2020-01-01')
              return new Response('ok')
            })
            """,
        }
        self.assertEqual(self.lines(files), [("supabase/functions/purge/index.ts", 6)])

    def test_pages_api_guard(self) -> None:
        files = {
            "pages/api/cron.ts": """
            import type { NextApiRequest, NextApiResponse } from 'next'
            export default async function handler(req: NextApiRequest, res: NextApiResponse) {
              const token = req.headers['x-cron-token']
              if (token && token !== process.env.CRON_TOKEN) return res.status(401).end()
              res.status(200).json({ ok: true })
            }
            """
        }
        self.assertEqual(self.lines(files), [("pages/api/cron.ts", 4)])

    def test_correct_checks_are_quiet(self) -> None:
        safe = [
            "if (auth !== `Bearer ${process.env.CRON_SECRET}`) return new Response(null, { status: 401 })",
            "if (!auth || auth !== `Bearer ${process.env.CRON_SECRET}`) return new Response(null, { status: 401 })",
            "if (!process.env.CRON_SECRET || auth !== `Bearer ${process.env.CRON_SECRET}`) "
            "return new Response(null, { status: 401 })",
            "if (auth == null) return new Response(null, { status: 401 })\n"
            "if (auth && auth !== `Bearer ${process.env.CRON_SECRET}`) return new Response(null, { status: 401 })",
            "if (auth) {\n  if (auth !== `Bearer ${process.env.CRON_SECRET}`) return new Response(null, { status: 401 })\n"
            "} else {\n  return new Response(null, { status: 401 })\n}",
            "if (auth && auth === `Bearer ${process.env.CRON_SECRET}`) { console.log('cron') }\n"
            "else { return new Response(null, { status: 401 }) }",
        ]
        for check in safe:
            with self.subTest(check=check):
                self.assertEqual(self.audit(cron(check)), [])

    def test_inverted_correct_and_rejecting_branches_are_quiet(self) -> None:
        # `!key || key === secret` that rejects is nonsense rather than a bypass; not reported.
        self.assertEqual(
            self.audit(
                cron(
                    "if (!key || key === process.env.CRON_SECRET) return new Response(null, { status: 401 })",
                    prelude="const key = request.headers.get('x-cron-secret')",
                )
            ),
            [],
        )

    def test_non_secret_headers_and_values_are_quiet(self) -> None:
        cases = [
            (
                "if (agent && agent !== 'vercel-cron/1.0') return new Response(null, { status: 403 })",
                "const agent = request.headers.get('user-agent')",
            ),
            (
                "if (auth && auth !== expected) return new Response(null, { status: 401 })",
                "const auth = request.headers.get('authorization'); const expected = 'Bearer abc'",
            ),
            (
                "if (auth && auth !== `Bearer ${process.env.NEXT_PUBLIC_SUPABASE_ANON_KEY}`) "
                "return new Response(null, { status: 401 })",
                "const auth = request.headers.get('authorization')",
            ),
        ]
        for check, prelude in cases:
            with self.subTest(check=check):
                self.assertEqual(self.audit(cron(check, prelude=prelude)), [])

    def test_throwing_method_on_nullable_header_is_quiet(self) -> None:
        # `auth.startsWith` throws on a missing header, so the request never reaches the job.
        self.assertEqual(
            self.audit(
                cron(
                    "if (auth.startsWith('Bearer ') && auth !== `Bearer ${process.env.CRON_SECRET}`) "
                    "return new Response(null, { status: 401 })"
                )
            ),
            [],
        )

    def test_user_sign_in_fallback_is_quiet(self) -> None:
        files = cron(
            "if (auth && auth !== `Bearer ${process.env.CRON_SECRET}`) return new Response(null, { status: 401 })\n"
            "const { data: { user } } = await supabase.auth.getUser()\n"
            "if (!user) return new Response(null, { status: 401 })",
            prelude="const supabase = await createClient(); const auth = request.headers.get('x-cron-secret')",
        )
        files[CRON_ROUTE] = "import { createClient } from '@/lib/supabase/server'\n" + files[CRON_ROUTE].lstrip("\n")
        self.assertEqual(self.audit(files), [])

    def test_client_code_is_quiet(self) -> None:
        files = {
            "app/cron-panel.tsx": """
            'use client'
            export function check(headers: Headers) {
              const auth = headers.get('authorization')
              if (auth && auth !== process.env.NEXT_PUBLIC_CRON_SECRET) throw new Error('Unauthorized')
            }
            """
        }
        self.assertEqual(self.audit(files), [])


# -- VS-AUTH-003 ----------------------------------------------------------------------

PAGE = "app/admin/page.tsx"


def admin_page(check: str, *, extra: str = "") -> dict[str, str]:
    return {
        PAGE: f"""
        import {{ redirect }} from 'next/navigation'
        import {{ createClient }} from '@/lib/supabase/server'
        {extra}
        export default async function AdminPage() {{
          const supabase = await createClient()
          const {{ data: {{ user }} }} = await supabase.auth.getUser()
          if (!user) redirect('/login')
          {check}
          return <main>Admin</main>
        }}
        """
    }


class MetadataRoleTest(AuthRuleTest):
    rule = "VS-AUTH-003"

    def test_direct_comparison_in_page(self) -> None:
        found = self.audit(admin_page("if (user.user_metadata.role !== 'admin') redirect('/')"))
        self.assertEqual(len(found), 1)
        self.assertEqual((found[0].primary.file, found[0].primary.line), (PAGE, 8))
        self.assertEqual((found[0].severity, found[0].confidence), ("high", "high"))
        self.assertIn("updateUser", found[0].evidence[0])

    def test_optional_chaining_bracket_and_boolean_flag(self) -> None:
        for check in (
            "if (user?.user_metadata?.role !== 'admin') redirect('/')",
            "if (user.user_metadata['role'] !== 'admin') notFound()",
            "if (!user.user_metadata?.is_admin) redirect('/')",
            "if (!['admin', 'owner'].includes(user.user_metadata.role)) redirect('/')",
        ):
            with self.subTest(check=check):
                self.assertEqual(self.lines(admin_page(check)), [(PAGE, 8)])

    def test_variables_and_destructuring(self) -> None:
        cases = [
            "const role = user.user_metadata?.role ?? 'member'\nif (role !== 'admin') redirect('/')",
            "const meta = user.user_metadata\nconst isAdmin = meta.role === 'admin'\nif (!isAdmin) redirect('/')",
            "const { user_metadata: { role } } = user\nif (role !== 'admin') redirect('/')",
            "const { role: userRole } = user.user_metadata ?? {}\nif (userRole !== 'admin') redirect('/')",
        ]
        for check in cases:
            with self.subTest(check=check):
                found = self.audit(admin_page(check))
                self.assertEqual(len(found), 1)
                self.assertEqual(found[0].primary.file, PAGE)

    def test_helper_points_at_read_and_entry(self) -> None:
        files = {
            "lib/roles.ts": """
            import type { User } from '@supabase/supabase-js'
            export function isStaff(user: User | null) {
              const meta = user?.user_metadata ?? {}
              return meta.role === 'staff'
            }
            """,
            "app/staff/actions.ts": """
            'use server'
            import { createClient } from '@/lib/supabase/server'
            import { createAdminClient } from '@/lib/supabase/admin'
            import { isStaff } from '@/lib/roles'
            export async function banUser(formData: FormData) {
              const supabase = await createClient()
              const { data: { user } } = await supabase.auth.getUser()
              if (!isStaff(user)) throw new Error('Forbidden')
              await createAdminClient().auth.admin.deleteUser(String(formData.get('id')))
            }
            """,
        }
        found = self.audit(files)
        self.assertEqual(len(found), 1)
        self.assertEqual((found[0].primary.file, found[0].primary.line), ("lib/roles.ts", 4))
        self.assertIn(("app/staff/actions.ts", 8), [(loc.file, loc.line) for loc in found[0].locations])

    def test_requirer_helper_that_redirects(self) -> None:
        files = {
            "lib/guard.ts": """
            import { redirect } from 'next/navigation'
            import { createClient } from '@/lib/supabase/server'
            export async function requireAdmin() {
              const supabase = await createClient()
              const { data: { user } } = await supabase.auth.getUser()
              if (user?.user_metadata?.role !== 'admin') redirect('/')
              return user
            }
            """,
            PAGE: """
            import { requireAdmin } from '@/lib/guard'
            export default async function AdminPage() {
              await requireAdmin()
              return <main>Admin</main>
            }
            """,
        }
        found = self.audit(files)
        self.assertEqual([(f.primary.file, f.primary.line) for f in found], [("lib/guard.ts", 6)])
        self.assertIn((PAGE, 2), [(loc.file, loc.line) for loc in found[0].locations])

    def test_route_403_and_privileged_write(self) -> None:
        route = """
        import { NextResponse } from 'next/server'
        import { createClient } from '@/lib/supabase/server'
        import { createAdminClient } from '@/lib/supabase/admin'
        export async function POST(request: Request) {
          const supabase = await createClient()
          const { data: { user } } = await supabase.auth.getUser()
          if (user?.user_metadata.plan === 'pro') {
            await createAdminClient().from('exports').insert({ owner_id: user.id })
          }
          return NextResponse.json({ ok: true })
        }
        """
        found = self.audit({"app/api/export/route.ts": route})
        self.assertEqual(len(found), 1)
        self.assertEqual(found[0].confidence, "medium")

    def test_middleware_gate(self) -> None:
        files = {
            "middleware.ts": """
            import { NextResponse, type NextRequest } from 'next/server'
            import { createServerClient } from '@supabase/ssr'
            export async function middleware(request: NextRequest) {
              const supabase = createServerClient(process.env.NEXT_PUBLIC_SUPABASE_URL!, process.env.NEXT_PUBLIC_SUPABASE_ANON_KEY!, { cookies: { getAll: () => request.cookies.getAll() } })
              const { data: { user } } = await supabase.auth.getUser()
              if (request.nextUrl.pathname.startsWith('/admin') && user?.user_metadata?.role !== 'admin') {
                return NextResponse.redirect(new URL('/', request.url))
              }
              return NextResponse.next()
            }
            """
        }
        self.assertEqual(self.lines(files), [("middleware.ts", 6)])

    def test_app_metadata_is_quiet(self) -> None:
        for check in (
            "if (user.app_metadata.role !== 'admin') redirect('/')",
            "const { role } = user.app_metadata\nif (role !== 'admin') redirect('/')",
        ):
            with self.subTest(check=check):
                self.assertEqual(self.audit(admin_page(check)), [])

    def test_display_and_non_role_fields_are_quiet(self) -> None:
        cases = [
            "const name = user.user_metadata.full_name\nconst role = user.user_metadata.role ?? 'member'\n"
            "console.log(name, role)",
            "if (!user.user_metadata?.onboarded) redirect('/onboarding')",
            "if (user.user_metadata.theme === 'dark') redirect('/dark')",
            "const role = user.user_metadata.role\nif (role) console.log(role)",
            # Positive routing on a role is navigation, not a denial.
            "if (user.user_metadata.role === 'teacher') redirect('/teacher')",
        ]
        for check in cases:
            with self.subTest(check=check):
                self.assertEqual(self.audit(admin_page(check)), [])

    def test_jsx_conditional_is_quiet(self) -> None:
        files = {
            "app/nav.tsx": """
            import Link from 'next/link'
            import { createClient } from '@/lib/supabase/server'
            export default async function Nav() {
              const supabase = await createClient()
              const { data: { user } } = await supabase.auth.getUser()
              return <nav>{user?.user_metadata?.role === 'admin' && <Link href="/admin">Admin</Link>}</nav>
            }
            """
        }
        self.assertEqual(self.audit(files), [])

    def test_client_component_is_quiet(self) -> None:
        files = {
            "app/admin/panel.tsx": """
            'use client'
            import { useRouter } from 'next/navigation'
            export function Panel({ user }: { user: { user_metadata: { role?: string } } }) {
              const router = useRouter()
              if (user.user_metadata.role !== 'admin') { router.replace('/'); return null }
              return <div>Admin</div>
            }
            """
        }
        self.assertEqual(self.audit(files), [])

    def test_info_object_helper_is_quiet(self) -> None:
        files = {
            "lib/profile.ts": """
            import type { User } from '@supabase/supabase-js'
            export function profileCard(user: User) {
              return { name: user.user_metadata.full_name, role: user.user_metadata.role }
            }
            """,
            **admin_page(
                "const card = profileCard(user)\nif (!card) redirect('/')",
                extra="import { profileCard } from '@/lib/profile'",
            ),
        }
        self.assertEqual(self.audit(files), [])


class HelpersTest(unittest.TestCase):
    def test_split_logical(self) -> None:
        self.assertEqual(split_logical("(a && b)"), ("&&", ["a", "b"]))
        self.assertEqual(split_logical("!a || (b && c)"), ("||", ["!a", "b && c"]))
        self.assertEqual(split_logical("a && b || c")[0], "mixed")
        self.assertEqual(split_logical("f(a && b)"), ("", ["f(a && b)"]))


class FixtureTest(unittest.TestCase):
    def test_new_fixtures_match_expected(self) -> None:
        for name in (
            "v20-metadata-role-admin",
            "s20-app-metadata-role",
            "v21-cron-secret-optional",
            "s21-cron-secret-required",
        ):
            with self.subTest(fixture=name):
                spec = json.loads((FIXTURES.parent / "expected-results" / f"{name}.json").read_text())
                findings = run_audit(FIXTURES / name, scanners=[]).findings
                got = sorted((f.rule_id, f.primary.file) for f in findings if f.kind == "vulnerability")
                want = sorted((item["rule_id"], item["file"]) for item in spec["expected"])
                self.assertEqual(got, want)


if __name__ == "__main__":
    unittest.main()
