"""Web-layer rules: VS-XSS-001, VS-SSRF-001, VS-REDIRECT-001 and VS-STORAGE-002."""

from __future__ import annotations

import unittest
from pathlib import Path
from typing import ClassVar

from tests.helpers import FIXTURES, make_tree
from vibeshield.audit import run_audit
from vibeshield.model import Finding
from vibeshield.webrules import _mask, _template_parts

WEB_RULES = {"VS-XSS-001", "VS-SSRF-001", "VS-REDIRECT-001", "VS-STORAGE-002"}

ADMIN = """
import { createClient } from '@supabase/supabase-js';
export function createAdminClient() {
  return createClient(process.env.NEXT_PUBLIC_SUPABASE_URL!, process.env.SUPABASE_SERVICE_ROLE_KEY!);
}
"""
SERVER = """
import { createServerClient } from '@supabase/ssr';
export async function createClient() {
  return createServerClient(process.env.NEXT_PUBLIC_SUPABASE_URL!, process.env.NEXT_PUBLIC_SUPABASE_ANON_KEY!, {});
}
"""


class WebRuleTest(unittest.TestCase):
    def audit(self, files: dict[str, str]) -> list[Finding]:
        tmp = make_tree({"lib/supabase/admin.ts": ADMIN, "lib/supabase/server.ts": SERVER, **files})
        try:
            return [f for f in run_audit(Path(tmp.name), scanners=[]).findings if f.rule_id in WEB_RULES]
        finally:
            tmp.cleanup()

    def rules(self, files: dict[str, str]) -> list[tuple[str, str, int]]:
        return sorted((f.rule_id, f.primary.file, f.primary.line) for f in self.audit(files))


class TextHelperTest(unittest.TestCase):
    def test_mask_blanks_strings_regexes_and_template_text(self) -> None:
        src = "a.replace(/[(]/g, '(') + `x ${b(1)} y`"
        masked = _mask(src)
        self.assertEqual(len(masked), len(src))
        self.assertNotIn("[(]", masked)
        self.assertIn("b(1)", masked)
        self.assertEqual(masked.count("("), 2)

    def test_template_parts(self) -> None:
        self.assertEqual(
            _template_parts("`https://${host}/a/${id}`"),
            [(False, "https://"), (True, "host"), (False, "/a/"), (True, "id")],
        )
        self.assertIsNone(_template_parts("`a` + `b`"))


class XssTest(WebRuleTest):
    PAGE = "app/posts/[slug]/page.tsx"

    def page(self, render: str, extra: str = "") -> dict[str, str]:
        return {
            self.PAGE: f"""
            import {{ createClient }} from '@/lib/supabase/server'
            {extra}
            export default async function Page({{ params }}: {{ params: Promise<{{ slug: string }}> }}) {{
              const {{ slug }} = await params
              const supabase = await createClient()
              const {{ data: comments }} = await supabase.from('comments').select('id, body').eq('post_slug', slug)
              return (
                <ul>
                  {{comments?.map((c) => (
                    <li key={{c.id}} {render} />
                  ))}}
                </ul>
              )
            }}
            """
        }

    def test_homemade_renderer_without_escaping_is_flagged_at_the_sink(self) -> None:
        files = self.page(
            "dangerouslySetInnerHTML={{ __html: toHtml(c.body) }}",
            "import { toHtml } from '@/lib/format'",
        )
        files["lib/format.ts"] = """
        export function toHtml(src: string) {
          const lines = src.split('\\n')
          return lines.map((line) => `<p>${line.replace(/_(.+?)_/g, '<em>$1</em>')}</p>`).join('')
        }
        """
        findings = self.audit(files)
        self.assertEqual(len(findings), 1)
        f = findings[0]
        self.assertEqual((f.rule_id, f.primary.file), ("VS-XSS-001", self.PAGE))
        self.assertEqual(f.confidence, "high")
        self.assertIn("lib/format.ts", f.files())

    def test_renderer_that_escapes_first_is_not_flagged(self) -> None:
        files = self.page(
            "dangerouslySetInnerHTML={{ __html: toHtml(c.body) }}",
            "import { toHtml } from '@/lib/format'",
        )
        files["lib/format.ts"] = """
        const escapeHtml = (s: string) => s.replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;')
        export function toHtml(src: string) {
          return escapeHtml(src).replace(/\\*\\*(.+?)\\*\\*/g, '<strong>$1</strong>')
        }
        """
        self.assertEqual(self.audit(files), [])

    def test_dompurify_and_json_ld_are_not_flagged(self) -> None:
        files = self.page(
            "dangerouslySetInnerHTML={{ __html: DOMPurify.sanitize(marked.parse(c.body) as string) }}",
            "import DOMPurify from 'isomorphic-dompurify'\nimport { marked } from 'marked'",
        )
        files["app/layout.tsx"] = """
        const theme = `document.documentElement.dataset.theme = localStorage.theme || 'light'`
        const ld = { '@type': 'WebSite', name: 'Acme' }
        export default function Root({ children }) {
          return (<html><head>
            <script dangerouslySetInnerHTML={{ __html: theme }} />
            <script type="application/ld+json" dangerouslySetInnerHTML={{ __html: JSON.stringify(ld) }} />
            <script dangerouslySetInnerHTML={{ __html: `window.GA_ID = '${process.env.NEXT_PUBLIC_GA_ID}'` }} />
          </head><body>{children}</body></html>)
        }
        """
        self.assertEqual(self.audit(files), [])

    def test_marked_without_sanitizer_is_flagged(self) -> None:
        files = self.page(
            "dangerouslySetInnerHTML={{ __html: marked.parse(c.body) }}", "import { marked } from 'marked'"
        )
        self.assertEqual(self.rules(files), [("VS-XSS-001", self.PAGE, 10)])

    def test_marked_with_sanitize_option_is_still_flagged(self) -> None:
        files = self.page(
            "dangerouslySetInnerHTML={{ __html: marked(c.body, { sanitize: true }) }}",
            "import { marked } from 'marked'",
        )
        self.assertEqual([r[0] for r in self.rules(files)], ["VS-XSS-001"])

    def test_stored_html_rendered_raw_is_flagged_medium(self) -> None:
        findings = self.audit(self.page("dangerouslySetInnerHTML={{ __html: c.body }}"))
        self.assertEqual([(f.rule_id, f.confidence) for f in findings], [("VS-XSS-001", "medium")])

    def test_stored_html_with_a_sanitizer_in_the_project_is_not_flagged(self) -> None:
        files = self.page("dangerouslySetInnerHTML={{ __html: c.body }}")
        files["app/actions.ts"] = """
        'use server'
        import sanitizeHtml from 'sanitize-html'
        export async function save(body: string) { return sanitizeHtml(body) }
        """
        self.assertEqual(self.audit(files), [])

    def test_prop_html_without_a_renderer_is_not_flagged(self) -> None:
        files = {
            "components/icon.tsx": """
            export function Icon({ svg, name }: { svg: string; name: string }) {
              const ICONS: Record<string, string> = { star: '<svg><path d="M0 0" /></svg>' }
              return (<>
                <span dangerouslySetInnerHTML={{ __html: svg }} />
                <span dangerouslySetInnerHTML={{ __html: ICONS[name] }} />
              </>)
            }
            """
        }
        self.assertEqual(self.audit(files), [])

    def test_icon_helper_with_lookup_is_not_a_renderer(self) -> None:
        files = {
            "lib/icons.ts": """
            const ICONS: Record<string, string> = { star: '<svg viewBox="0 0 1 1"></svg>' }
            export function iconSvg(name: string) {
              return ICONS[name] ?? '<svg></svg>'
            }
            """,
            "components/icon.tsx": """
            import { iconSvg } from '@/lib/icons'
            export function Icon({ name }: { name: string }) {
              return <span dangerouslySetInnerHTML={{ __html: iconSvg(name) }} />
            }
            """,
        }
        self.assertEqual(self.audit(files), [])

    def test_static_markdown_from_files_is_not_flagged(self) -> None:
        files = {
            "lib/posts.ts": """
            import fs from 'fs'
            import path from 'path'
            import { marked } from 'marked'
            export async function getPost(slug: string) {
              const file = fs.readFileSync(path.join(process.cwd(), 'posts', `${slug}.md`), 'utf8')
              return { html: marked.parse(file) as string }
            }
            """,
            "app/blog/[slug]/page.tsx": """
            import { getPost } from '@/lib/posts'
            export default async function Post({ params }) {
              const post = await getPost((await params).slug)
              return <article dangerouslySetInnerHTML={{ __html: post.html }} />
            }
            """,
        }
        self.assertEqual(self.audit(files), [])

    def test_inner_html_from_search_params_is_flagged(self) -> None:
        files = {
            "app/search/page.tsx": """
            export default async function Search({ searchParams }) {
              const { q } = await searchParams
              return <p dangerouslySetInnerHTML={{ __html: `Results for <b>${q}</b>` }} />
            }
            """
        }
        self.assertEqual([r[0] for r in self.rules(files)], ["VS-XSS-001"])

    def test_client_state_filled_from_a_query_is_flagged(self) -> None:
        files = {
            "components/bio.tsx": """
            'use client'
            import { useEffect, useState } from 'react'
            import { createClient } from '@/lib/supabase/client'
            export function Bio({ userId }: { userId: string }) {
              const [profile, setProfile] = useState<{ bio: string } | null>(null)
              useEffect(() => {
                const supabase = createClient()
                async function load() {
                  const { data } = await supabase.from('profiles').select('bio').eq('id', userId).single()
                  setProfile(data)
                }
                load()
              }, [userId])
              if (!profile) return null
              return <div dangerouslySetInnerHTML={{ __html: profile.bio }} />
            }
            """
        }
        findings = self.audit(files)
        self.assertEqual([(f.rule_id, f.primary.file) for f in findings], [("VS-XSS-001", "components/bio.tsx")])

    def test_inner_html_clear_is_not_flagged(self) -> None:
        files = {
            "components/chat.tsx": """
            'use client'
            export function reset(el: HTMLElement, note: string) {
              el.innerHTML = ''
              el.innerHTML = '<p class="empty">No messages</p>'
              el.textContent = note
            }
            """
        }
        self.assertEqual(self.audit(files), [])


class SsrfTest(WebRuleTest):
    ROUTE = "app/api/preview/route.ts"

    def route(self, body: str) -> dict[str, str]:
        return {
            self.ROUTE: f"""
            import {{ NextResponse }} from 'next/server'
            export async function GET(request: Request) {{
              const {{ searchParams }} = new URL(request.url)
              {body}
            }}
            """
        }

    def test_fetch_of_query_url_is_flagged_and_echo_raises_confidence(self) -> None:
        findings = self.audit(
            self.route(
                "const target = searchParams.get('url')!\n"
                "              const res = await fetch(target)\n"
                "              return new NextResponse(await res.text())"
            )
        )
        self.assertEqual(
            [(f.rule_id, f.primary.file, f.confidence) for f in findings], [("VS-SSRF-001", self.ROUTE, "high")]
        )

    def test_json_body_url_through_new_url_is_flagged(self) -> None:
        files = {
            "app/api/import/route.ts": """
            export async function POST(req: Request) {
              const body = await req.json();
              const feed = new URL(body.feedUrl);
              await fetch(feed.toString(), { method: 'GET' });
              return Response.json({ ok: true });
            }
            """
        }
        self.assertEqual([r[0] for r in self.rules(files)], ["VS-SSRF-001"])

    def test_server_action_argument_is_flagged(self) -> None:
        files = {
            "app/actions.ts": """
            'use server'
            import axios from 'axios'
            export async function importAvatar(imageUrl: string) {
              const { data } = await axios.get(imageUrl, { responseType: 'arraybuffer' })
              return data.length
            }
            """
        }
        self.assertEqual([r[0] for r in self.rules(files)], ["VS-SSRF-001"])

    def test_fixed_host_with_user_path_is_not_flagged(self) -> None:
        files = self.route(
            "const id = searchParams.get('id')\n"
            "              const a = await fetch(`https://api.stripe.com/v1/customers/${id}`)\n"
            "              const b = await fetch('https://api.github.com/users/' + id)\n"
            "              const c = await fetch(`${process.env.API_URL}/items/${id}`)\n"
            "              const d = await fetch(new URL(`/v1/${id}`, 'https://api.example.com'))\n"
            "              return NextResponse.json({ a: a.ok, b: b.ok, c: c.ok, d: d.ok })"
        )
        self.assertEqual(self.audit(files), [])

    def test_allowlisted_host_is_not_flagged(self) -> None:
        files = self.route(
            "const ALLOWED = ['images.example.com']\n"
            "              const target = new URL(searchParams.get('url') ?? '')\n"
            "              if (!ALLOWED.includes(target.hostname)) return new Response('no', { status: 400 })\n"
            "              return fetch(target)"
        )
        self.assertEqual(self.audit(files), [])

    def test_fixed_origin_check_is_not_flagged(self) -> None:
        files = self.route(
            "const target = new URL(searchParams.get('url') ?? '')\n"
            "              if (target.origin !== 'https://cdn.example.com') return new Response('no', { status: 400 })\n"
            "              return fetch(target)"
        )
        self.assertEqual(self.audit(files), [])

    def test_lookup_table_is_not_flagged(self) -> None:
        files = self.route(
            "const ENDPOINTS: Record<string, string> = { a: 'https://a.example.com', b: 'https://b.example.com' }\n"
            "              const res = await fetch(ENDPOINTS[searchParams.get('svc') ?? 'a'])\n"
            "              return NextResponse.json(await res.json())"
        )
        self.assertEqual(self.audit(files), [])

    def test_signed_webhook_is_not_flagged(self) -> None:
        files = {
            "app/api/hooks/route.ts": """
            export async function POST(req: Request) {
              if (req.headers.get('authorization') !== `Bearer ${process.env.HOOK_SECRET}`) {
                return new Response('unauthorized', { status: 401 })
              }
              const { callback } = await req.json()
              await fetch(callback, { method: 'POST' })
              return new Response('ok')
            }
            """
        }
        self.assertEqual(self.audit(files), [])


class RedirectTest(WebRuleTest):
    ROUTE = "app/auth/callback/route.ts"

    def callback(self, check: str, target: str) -> dict[str, str]:
        return {
            self.ROUTE: f"""
            import {{ NextResponse }} from 'next/server'
            import {{ redirect }} from 'next/navigation'
            export async function GET(request: Request) {{
              const {{ searchParams, origin }} = new URL(request.url)
              let next = searchParams.get('next') ?? '/'
              {check}
              {target}
            }}
            """
        }

    def test_unchecked_next_is_flagged(self) -> None:
        self.assertEqual(
            [r[0] for r in self.rules(self.callback("", "return NextResponse.redirect(new URL(next, origin))"))],
            ["VS-REDIRECT-001"],
        )

    def test_starts_with_slash_only_is_flagged_for_new_url_and_redirect(self) -> None:
        check = "if (!next.startsWith('/')) next = '/'"
        self.assertEqual(
            [r[0] for r in self.rules(self.callback(check, "return NextResponse.redirect(new URL(next, origin))"))],
            ["VS-REDIRECT-001"],
        )
        findings = self.audit(self.callback(check, "redirect(next)"))
        self.assertEqual([f.rule_id for f in findings], ["VS-REDIRECT-001"])
        self.assertTrue(any("starts with `/`" in e for e in findings[0].evidence))

    def test_double_slash_check_is_not_flagged(self) -> None:
        check = "if (!next.startsWith('/') || next.startsWith('//') || next.startsWith('/\\\\')) next = '/'"
        self.assertEqual(self.audit(self.callback(check, "redirect(next)")), [])

    def test_origin_comparison_is_not_flagged(self) -> None:
        files = self.callback(
            "const target = new URL(next, origin)\n              if (target.origin !== origin) next = '/'",
            "return NextResponse.redirect(new URL(next, origin))",
        )
        self.assertEqual(self.audit(files), [])

    def test_origin_concat(self) -> None:
        unchecked = self.audit(self.callback("", "return NextResponse.redirect(`${origin}${next}`)"))
        self.assertEqual([(f.rule_id, f.confidence) for f in unchecked], [("VS-REDIRECT-001", "medium")])
        checked = self.callback(
            "if (!next.startsWith('/')) next = '/'", "return NextResponse.redirect(`${origin}${next}`)"
        )
        self.assertEqual(self.audit(checked), [])

    def test_fixed_paths_are_not_flagged(self) -> None:
        files = self.callback(
            "const id = searchParams.get('id')",
            "if (id) redirect(`/posts/${id}`)\n"
            "              return NextResponse.redirect(new URL('/login', request.url))",
        )
        self.assertEqual(self.audit(files), [])

    def test_server_action_argument_is_not_a_redirect_vector(self) -> None:
        files = {
            "app/actions.ts": """
            'use server'
            import { redirect } from 'next/navigation'
            export async function go(path: string) { return redirect(path) }
            export async function signIn(formData: FormData) {
              redirect(String(formData.get('redirectTo') ?? '/'))
            }
            """
        }
        self.assertEqual(self.audit(files), [])

    def test_server_action_form_field_filled_from_the_query_is_flagged(self) -> None:
        files = {
            "app/login/actions.ts": """
            'use server'
            import { redirect } from 'next/navigation'
            export async function signIn(formData: FormData) {
              redirect(String(formData.get('redirectTo') ?? '/'))
            }
            """,
            "app/login/page.tsx": """
            import { signIn } from './actions'
            export default async function Login({ searchParams }) {
              const { redirectTo } = await searchParams
              return <form action={signIn}><input type="hidden" name="redirectTo" value={redirectTo} /></form>
            }
            """,
        }
        findings = self.audit(files)
        self.assertEqual([f.rule_id for f in findings], ["VS-REDIRECT-001"])
        self.assertIn("app/login/page.tsx", findings[0].files())


class SignedUrlTest(WebRuleTest):
    ROUTE = "app/api/files/route.ts"

    def route(
        self, path_line: str, client: str = "createAdminClient()", method: str = "createSignedUrl"
    ) -> dict[str, str]:
        return {
            self.ROUTE: f"""
            import {{ createClient }} from '@/lib/supabase/server'
            import {{ createAdminClient }} from '@/lib/supabase/admin'
            export async function POST(request: Request) {{
              const supabase = await createClient()
              const {{ data: {{ user }} }} = await supabase.auth.getUser()
              if (!user) return new Response('unauthorized', {{ status: 401 }})
              const body = await request.json()
              const storage = {client}
              {path_line}
              const {{ data }} = await storage.storage.from('files').{method}(path, 60)
              return Response.json(data)
            }}
            """
        }

    def test_path_from_body_with_service_role_is_flagged(self) -> None:
        findings = self.audit(self.route("const path = body.path"))
        self.assertEqual([(f.rule_id, f.confidence) for f in findings], [("VS-STORAGE-002", "high")])

    def test_download_and_signed_urls_are_covered(self) -> None:
        self.assertEqual(len(self.audit(self.route("const path = body.path", method="download"))), 1)

    def test_user_scoped_client_is_not_flagged(self) -> None:
        self.assertEqual(self.audit(self.route("const path = body.path", client="supabase")), [])

    def test_path_prefixed_with_the_user_id_is_not_flagged(self) -> None:
        self.assertEqual(self.audit(self.route("const path = `${user.id}/${body.name}`")), [])

    def test_path_checked_against_the_user_folder_is_not_flagged(self) -> None:
        line = (
            "const path: string = body.path\n"
            "              if (!path.startsWith(`${user.id}/`)) return new Response('forbidden', { status: 403 })"
        )
        self.assertEqual(self.audit(self.route(line)), [])

    def test_path_from_a_database_row_is_not_flagged(self) -> None:
        line = (
            "const { data: doc } = await storage.from('documents').select('storage_path')"
            ".eq('id', body.id).eq('owner_id', user.id).single()\n"
            "              const path = doc!.storage_path"
        )
        self.assertEqual(self.audit(self.route(line)), [])


class FixtureTest(unittest.TestCase):
    CASES: ClassVar[dict[str, set[tuple[str, str]]]] = {
        "v16-stored-xss": {("VS-XSS-001", "app/posts/[slug]/page.tsx")},
        "s16-escaped-html": set(),
        "v17-ssrf-fetch-url": {("VS-SSRF-001", "lib/preview.ts")},
        "s17-allowlisted-fetch": set(),
        "v18-open-redirect-next": {
            ("VS-REDIRECT-001", "app/auth/callback/route.ts"),
            ("VS-REDIRECT-001", "app/login/actions.ts"),
        },
        "s18-safe-next-path": set(),
        "v19-signed-url-client-path": {("VS-STORAGE-002", "app/api/documents/[id]/download/route.ts")},
        "s19-signed-url-stored-path": set(),
    }

    def test_fixtures(self) -> None:
        for name, expected in self.CASES.items():
            with self.subTest(fixture=name):
                findings = run_audit(FIXTURES / name, scanners=[]).findings
                vulns = {(f.rule_id, f.primary.file) for f in findings if f.kind == "vulnerability"}
                self.assertEqual(vulns, expected)


if __name__ == "__main__":
    unittest.main()
