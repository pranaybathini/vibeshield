from __future__ import annotations

import base64
import json
import unittest
from pathlib import Path

from tests.helpers import FIXTURES, make_tree
from vibeshield.audit import run_audit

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


def rules(path: Path) -> list[tuple[str, str]]:
    result = run_audit(path, scanners=[])
    return sorted((f.rule_id, f.primary.file) for f in result.findings)


def jwt(payload: dict[str, object]) -> str:
    def enc(obj: dict[str, object]) -> str:
        return base64.urlsafe_b64encode(json.dumps(obj).encode()).decode().rstrip("=")

    return f"{enc({'alg': 'HS256'})}.{enc(payload)}.c2lnbmF0dXJlLXBsYWNlaG9sZGVy"


class CheckTest(unittest.TestCase):
    def audit(self, files: dict[str, str]) -> list[tuple[str, str]]:
        tmp = make_tree(files)
        try:
            return rules(Path(tmp.name))
        finally:
            tmp.cleanup()

    def test_cross_file_idor_and_its_fix(self) -> None:
        route = """
        import { createClient } from '@/lib/supabase/server';
        import { load } from '@/lib/items';
        export async function GET(_r: Request, { params }: { params: Promise<{ id: string }> }) {
          const supabase = await createClient();
          const { data: { user } } = await supabase.auth.getUser();
          const { id } = await params;
          const item = await load(id);
          %s
          return Response.json(item);
        }
        """
        lib = """
        import { createAdminClient } from '@/lib/supabase/admin';
        export async function load(itemId: string) {
          const db = createAdminClient();
          const { data } = await db.from('items').select('*').eq('id', itemId).single();
          return data;
        }
        """
        base = {"lib/supabase/admin.ts": ADMIN, "lib/supabase/server.ts": SERVER, "lib/items.ts": lib}
        vulnerable = self.audit({**base, "app/api/items/[id]/route.ts": route % ""})
        self.assertIn(("VS-AUTHZ-001", "app/api/items/[id]/route.ts"), vulnerable)
        fixed = self.audit(
            {
                **base,
                "app/api/items/[id]/route.ts": route
                % "if (item.user_id !== user.id) return new Response(null, { status: 404 });",
            }
        )
        self.assertNotIn("VS-AUTHZ-001", [r for r, _ in fixed])

    def test_unauthenticated_action_vs_signature_verified_webhook(self) -> None:
        action = """
        'use server';
        import { createAdminClient } from '@/lib/supabase/admin';
        export async function remove(id: string) {
          await createAdminClient().from('things').delete().eq('id', id);
        }
        """
        self.assertIn(
            ("VS-AUTH-001", "app/actions.ts"), self.audit({"lib/supabase/admin.ts": ADMIN, "app/actions.ts": action})
        )
        webhook = """
        import { createAdminClient } from '@/lib/supabase/admin';
        export async function POST(request: Request) {
          const event = stripe.webhooks.constructEvent(await request.text(), request.headers.get('stripe-signature'), secret);
          const admin = createAdminClient();
          await admin.from('payments').update({ paid: true }).eq('id', event.id);
          return Response.json({});
        }
        """
        found = self.audit({"lib/supabase/admin.ts": ADMIN, "app/api/hook/route.ts": webhook})
        self.assertNotIn("VS-AUTH-001", [r for r, _ in found])

    def test_hardcoded_keys_by_jwt_role(self) -> None:
        service = jwt({"role": "service_role", "iss": "supabase"})
        anon = jwt({"role": "anon", "iss": "supabase"})
        found = self.audit(
            {"lib/a.ts": f"export const k = '{service}';\n", "lib/b.ts": f"export const k = '{anon}';\n"}
        )
        self.assertIn(("VS-KEY-001", "lib/a.ts"), found)
        self.assertNotIn(("VS-KEY-001", "lib/b.ts"), found)

    def test_missing_server_only_is_an_improvement_not_a_vulnerability(self) -> None:
        tmp = make_tree({"lib/supabase/admin.ts": ADMIN})
        result = run_audit(Path(tmp.name), scanners=[])
        tmp.cleanup()
        self.assertEqual([(f.rule_id, f.kind) for f in result.findings], [("VS-HARDEN-001", "improvement")])

    def test_rpc_definer_variants(self) -> None:
        sql = """
        create function public.open_fn(u uuid) returns void language sql security definer as $$ delete from public.t where id = u; $$;
        create function public.guarded(u uuid) returns void language plpgsql security definer as $$ begin if auth.uid() <> u then raise exception 'no'; end if; end; $$;
        create function public.trig() returns trigger language plpgsql security definer as $$ begin return new; end; $$;
        create function public.revoked(u uuid) returns void language sql security definer as $$ select 1; $$;
        revoke execute on function public.revoked(uuid) from public, anon, authenticated;
        """
        found = self.audit({"supabase/migrations/1.sql": sql})
        self.assertEqual([r for r in found if r[0] == "VS-RPC-001"], [("VS-RPC-001", "supabase/migrations/1.sql")])

    def test_rpc_revoke_from_public_alone_is_not_enough(self) -> None:
        sql = """
        create function public.wipe() returns void language sql security definer as $$ delete from public.t; $$;
        revoke execute on function public.wipe() from public;
        create function public.ping() returns int language sql security definer as $$ select 1; $$;
        """
        found = self.audit({"supabase/migrations/1.sql": sql})
        self.assertEqual([r for r in found if r[0] == "VS-RPC-001"], [("VS-RPC-001", "supabase/migrations/1.sql")])

    def test_supabase_cli_demo_key_is_not_a_secret(self) -> None:
        demo = jwt({"role": "service_role", "iss": "supabase-demo"})
        self.assertEqual(self.audit({"lib/a.ts": f"export const k = '{demo}';\n"}), [])

    def test_owner_writable_privilege_column(self) -> None:
        base = """
        create table public.profiles (id uuid primary key references auth.users, name text, is_admin boolean, plan text);
        alter table public.profiles enable row level security;
        create policy "own" on public.profiles for update to authenticated
          using (auth.uid() = id) with check (auth.uid() = id);
        """
        self.assertIn(("VS-RLS-003", "supabase/migrations/1.sql"), self.audit({"supabase/migrations/1.sql": base}))
        grants = (
            base
            + """
        revoke update on public.profiles from authenticated;
        grant update (name) on public.profiles to authenticated;
        """
        )
        self.assertEqual(self.audit({"supabase/migrations/1.sql": grants}), [])
        trigger = (
            base
            + """
        create function public.freeze() returns trigger language plpgsql as $$
        begin new.is_admin := old.is_admin; new.plan := old.plan; return new; end; $$;
        create trigger freeze before update on public.profiles for each row execute function public.freeze();
        """
        )
        self.assertEqual(self.audit({"supabase/migrations/1.sql": trigger}), [])

    def test_public_and_authenticated_only_reads(self) -> None:
        sql = """
        create table public.posts (id int, user_id uuid references auth.users, body text, published boolean);
        alter table public.posts enable row level security;
        create policy "Published posts are public" on public.posts for select using (published = true);
        create table public.messages (id int, user_id uuid references auth.users, body text);
        alter table public.messages enable row level security;
        create policy "read" on public.messages for select using (auth.role() = 'authenticated');
        create table public.hooks (id int, user_id uuid references auth.users);
        alter table public.hooks enable row level security;
        create policy "hook" on public.hooks for select to supabase_auth_admin using (true);
        """
        tmp = make_tree({"supabase/migrations/1.sql": sql})
        result = run_audit(Path(tmp.name), scanners=[])
        tmp.cleanup()
        got = sorted((f.rule_id, f.severity, f.kind) for f in result.findings)
        self.assertEqual(got, [("VS-RLS-002", "medium", "vulnerability"), ("VS-RLS-004", "low", "improvement")])

    def test_edge_functions(self) -> None:
        admin = "const db = createClient(Deno.env.get('SUPABASE_URL')!, Deno.env.get('SUPABASE_SERVICE_ROLE_KEY')!);\n"
        open_fn = (
            admin + "Deno.serve(async (req) => { await db.from('t').delete().neq('id', 0); return new Response(); });\n"
        )
        cron = (
            admin
            + "const SECRET = Deno.env.get('CRON_SECRET');\n"
            + "Deno.serve(async (req) => { if (req.headers.get('x-secret') !== SECRET) return new Response('', "
            + "{ status: 403 }); await db.from('t').delete().neq('id', 0); return new Response(); });\n"
        )
        found = self.audit(
            {
                "supabase/functions/open/index.ts": "import { createClient } from 'npm:@supabase/supabase-js@2';\n"
                + open_fn,
                "supabase/functions/cron/index.ts": "import { createClient } from 'npm:@supabase/supabase-js@2';\n"
                + cron,
            }
        )
        self.assertEqual(found, [("VS-AUTH-001", "supabase/functions/open/index.ts")])

    def test_get_session_in_browser_code_is_fine(self) -> None:
        store = "import { supabase } from './client';\nexport async function load() { return supabase.auth.getSession(); }\n"
        page = (
            "export async function getServerSideProps(ctx) { const s = await sb.auth.getSession(); return { props: {} }; }\n"
            "export default function P() { return null; }\n"
        )
        found = self.audit({"stores/auth.ts": store, "pages/account.tsx": page})
        self.assertEqual(found, [("VS-AUTH-002", "pages/account.tsx")])

    def test_no_sql_is_reported_as_not_possible(self) -> None:
        tmp = make_tree({"app/page.tsx": "export default function P() { return null; }\n"})
        result = run_audit(Path(tmp.name), scanners=[])
        tmp.cleanup()
        self.assertTrue(any("No SQL migrations" in n for n in result.coverage.not_possible))

    def test_fixture_evidence_points_at_real_lines(self) -> None:
        result = run_audit(FIXTURES / "v03-idor-cross-file", scanners=[])
        finding = next(f for f in result.findings if f.rule_id == "VS-AUTHZ-001")
        query = finding.locations[1]
        lines = (FIXTURES / "v03-idor-cross-file" / query.file).read_text().splitlines()
        self.assertEqual(query.file, "lib/bookings.ts")
        self.assertIn("await supabase", lines[query.line - 1])
        self.assertIn(".from('bookings')", lines[query.line])


if __name__ == "__main__":
    unittest.main()
