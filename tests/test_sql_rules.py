from __future__ import annotations

import unittest
from pathlib import Path

from tests.helpers import FIXTURES, make_tree
from vibeshield.audit import run_audit
from vibeshield.model import Finding
from vibeshield.sqlmodel import SqlModel, load_sql
from vibeshield.sqlrules import check_policy_history

ORDERS = """
create table public.shops (
  id uuid primary key,
  owner_id uuid not null references auth.users (id),
  is_active boolean not null default true
);
create table public.orders (
  id uuid primary key,
  shop_id uuid not null references public.shops (id),
  customer_id uuid not null references auth.users (id),
  visibility text not null default 'private',
  total_cents integer not null
);
alter table public.shops enable row level security;
alter table public.orders enable row level security;
create policy "own orders" on public.orders for select to authenticated
  using ((select auth.uid()) = customer_id);
"""


def model(*files: str) -> SqlModel:
    tree = {f"supabase/migrations/{index:02d}.sql": text for index, text in enumerate(files)}
    tmp = make_tree(tree)
    try:
        root = Path(tmp.name)
        return load_sql(root, sorted(root.rglob("*.sql")))
    finally:
        tmp.cleanup()


def rules(sql: SqlModel, rule_id: str) -> list[Finding]:
    return [f for f in check_policy_history(sql) if f.rule_id == rule_id]


class DroppedPolicyModelTest(unittest.TestCase):
    def test_drop_is_recorded_with_its_location(self) -> None:
        sql = model(ORDERS, '-- tighten later\n\ndrop policy "own orders" on public.orders;\n')
        self.assertEqual(sql.policies_for("orders"), [])
        self.assertEqual(len(sql.dropped_policies), 1)
        dropped = sql.dropped_policies[0]
        self.assertEqual(dropped.policy.name, "own orders")
        self.assertEqual((dropped.file, dropped.line), ("supabase/migrations/01.sql", 3))

    def test_policy_created_after_drop_in_same_file_is_kept(self) -> None:
        sql = model(
            ORDERS
            + 'drop policy "own orders" on public.orders;\n'
            + 'create policy "own orders" on public.orders for select to authenticated using (auth.uid() = customer_id);\n'
        )
        self.assertEqual([p.name for p in sql.policies_for("orders")], ["own orders"])
        self.assertEqual(len(sql.dropped_policies), 1)


class LoosenedPolicyTest(unittest.TestCase):
    def test_later_deny_all_policy_is_not_a_loosening(self) -> None:
        later = 'create policy "nobody" on public.orders for all to authenticated using (false);\n'
        self.assertEqual(rules(model(ORDERS, later), "VS-RLS-005"), [])

    def test_exists_on_some_other_row_fires_medium(self) -> None:
        sql = model(
            ORDERS,
            """
            create policy "sellers" on public.orders for select to authenticated
              using (exists (select 1 from public.shops s where s.owner_id = (select auth.uid())));
            """,
        )
        (finding,) = rules(sql, "VS-RLS-005")
        self.assertEqual(finding.confidence, "medium")
        self.assertEqual(finding.primary.file, "supabase/migrations/01.sql")
        self.assertEqual(finding.locations[1].file, "supabase/migrations/00.sql")
        self.assertIn("wrong rows", finding.title)

    def test_exists_tied_to_the_row_is_safe(self) -> None:
        for condition in ("s.id = shop_id", "s.id = orders.shop_id", "orders.shop_id = s.id"):
            sql = model(
                ORDERS,
                f"""
                create policy "sellers" on public.orders for select to authenticated
                  using (exists (select 1 from public.shops s where {condition} and s.owner_id = auth.uid()));
                """,
            )
            self.assertEqual(rules(sql, "VS-RLS-005"), [], condition)

    def test_exists_on_unknown_table_with_outer_column_is_assumed_tied(self) -> None:
        sql = model(
            ORDERS,
            """
            create policy "sellers" on public.orders for select to authenticated
              using (exists (select 1 from public.staff st where st.shop = shop_id and st.user_id = auth.uid()));
            """,
        )
        self.assertEqual(rules(sql, "VS-RLS-005"), [])

    def test_global_role_gates_are_not_cross_tenant(self) -> None:
        profiles = """
            create table public.profiles (id uuid primary key references auth.users (id), role text);
            create table public.support_agents (user_id uuid primary key);
        """
        for condition in (
            "select 1 from public.profiles p where p.id = auth.uid() and p.role = 'admin'",
            "select 1 from public.support_agents a where a.user_id = auth.uid()",
        ):
            sql = model(
                ORDERS + profiles,
                f'create policy "staff" on public.orders for select to authenticated using (exists ({condition}));',
            )
            self.assertEqual(rules(sql, "VS-RLS-005"), [], condition)

    def test_dropped_scoped_policy_replaced_without_caller_check_fires_high(self) -> None:
        sql = model(
            ORDERS,
            """
            drop policy "own orders" on public.orders;
            create policy "orders of active shops" on public.orders for select to authenticated
              using (exists (select 1 from public.shops s where s.id = orders.shop_id and s.is_active));
            """,
        )
        (finding,) = rules(sql, "VS-RLS-005")
        self.assertEqual(finding.confidence, "high")
        self.assertEqual(finding.severity, "high")
        self.assertEqual(len(finding.locations), 3)
        self.assertTrue(any("drops policy" in e for e in finding.evidence))

    def test_row_visibility_flag(self) -> None:
        added = """
            create policy "non-private orders" on public.orders for select to authenticated
              using (visibility <> 'private');
        """
        # Beside the owner's policy this is the usual "public rows" design.
        self.assertEqual(rules(model(ORDERS, added), "VS-RLS-005"), [])
        # Replacing the owner's policy with it is reported, with less certainty.
        (finding,) = rules(model(ORDERS, 'drop policy "own orders" on public.orders;\n' + added), "VS-RLS-005")
        self.assertEqual((finding.confidence, finding.severity), ("medium", "medium"))

    def test_left_to_rls_002_when_it_already_reports_the_policy(self) -> None:
        tmp = make_tree(
            {
                "supabase/migrations/00.sql": ORDERS,
                "supabase/migrations/01.sql": """
                    create policy "big orders" on public.orders for select to authenticated
                      using (total_cents > 0);
                """,
            }
        )
        try:
            result = run_audit(Path(tmp.name))
        finally:
            tmp.cleanup()
        ids = [f.rule_id for f in result.findings]
        self.assertIn("VS-RLS-002", ids)
        self.assertNotIn("VS-RLS-005", ids)

    def test_public_intent_unowned_tables_and_single_file(self) -> None:
        public_name = """
            create policy "Anyone can view orders" on public.orders for select
              using (exists (select 1 from public.shops s where s.is_active));
        """
        self.assertEqual(rules(model(ORDERS, public_name), "VS-RLS-005"), [])
        unowned = """
            create table public.tags (id uuid primary key, label text);
            alter table public.tags enable row level security;
            create policy "own" on public.tags for select to authenticated using (auth.uid() is not null);
        """
        later = 'create policy "all tags" on public.tags for select using (exists (select 1 from public.shops));'
        self.assertEqual(rules(model(unowned, later), "VS-RLS-005"), [])
        same_file = ORDERS + (
            'create policy "sellers" on public.orders for select to authenticated\n'
            "  using (exists (select 1 from public.shops s where s.owner_id = auth.uid()));\n"
        )
        self.assertEqual(rules(model(same_file), "VS-RLS-005"), [])

    def test_commands_must_overlap(self) -> None:
        sql = model(
            ORDERS,
            """
            create policy "sellers delete" on public.orders for delete to authenticated
              using (exists (select 1 from public.shops s where s.owner_id = auth.uid()));
            """,
        )
        self.assertEqual(rules(sql, "VS-RLS-005"), [])


PROFILES = """
create table public.profiles (
  id uuid primary key references auth.users (id),
  full_name text,
  role text not null default 'member'
);
"""


def trigger(values: str, extra: str = "") -> str:
    return (
        PROFILES
        + "create function public.handle_new_user() returns trigger language plpgsql security definer as $$\n"
        + "begin\n"
        + extra
        + f"  insert into public.profiles (id, full_name, role) values (new.id, {values});\n"
        + "  return new;\nend;\n$$;\n"
    )


class MetadataRoleTest(unittest.TestCase):
    def test_policy_reading_user_metadata(self) -> None:
        for expr in (
            "(auth.jwt() -> 'user_metadata' ->> 'role') = 'admin'",
            "(auth.jwt() #>> '{user_metadata,role}') = 'admin'",
            "exists (select 1 from auth.users u where u.id = auth.uid() and u.raw_user_meta_data ->> 'role' = 'admin')",
        ):
            sql = model(
                PROFILES + f'create policy "admins" on public.profiles for select to authenticated using ({expr});'
            )
            (finding,) = rules(sql, "VS-AUTH-003")
            self.assertEqual(finding.primary.line, 6, expr)

    def test_app_metadata_is_safe(self) -> None:
        sql = model(
            PROFILES
            + 'create policy "admins" on public.profiles for select to authenticated '
            + "using ((auth.jwt() -> 'app_metadata' ->> 'role') = 'admin');\n"
            + "create function public.is_admin() returns boolean language sql security definer as $$\n"
            + "  select (auth.jwt() -> 'app_metadata' ->> 'role') = 'admin'\n$$;\n"
        )
        self.assertEqual(rules(sql, "VS-AUTH-003"), [])

    def test_helper_function_used_by_policy(self) -> None:
        sql = model(
            PROFILES
            + "create function public.is_admin() returns boolean language sql stable as $$\n"
            + "  select coalesce((auth.jwt() -> 'user_metadata' ->> 'is_admin')::boolean, false)\n$$;\n"
            + 'create policy "admins" on public.profiles for update to authenticated using (public.is_admin());\n'
        )
        (finding,) = rules(sql, "VS-AUTH-003")
        self.assertEqual(finding.primary.line, 6)
        self.assertEqual(finding.locations[1].line, 9)

    def test_text_helper_compared_in_policy(self) -> None:
        sql = model(
            PROFILES
            + "create function public.my_role() returns text language sql security definer as $$\n"
            + "  select raw_user_meta_data ->> 'role' from auth.users where id = auth.uid()\n$$;\n"
            + "create policy \"admins\" on public.profiles for delete to authenticated using (public.my_role() = 'admin');\n"
        )
        (finding,) = rules(sql, "VS-AUTH-003")
        self.assertEqual([loc.line for loc in finding.locations], [6, 9])

    def test_security_definer_rpc(self) -> None:
        checked = model(
            PROFILES
            + "create function public.ban(target uuid) returns void language plpgsql security definer as $$\n"
            + "begin\n  if (auth.jwt() -> 'user_metadata' ->> 'role') <> 'moderator' then raise exception 'no'; end if;\n"
            + "  update public.profiles set role = 'banned' where id = target;\nend;\n$$;\n"
        )
        self.assertEqual(len(rules(checked, "VS-AUTH-003")), 1)
        display_only = model(
            PROFILES
            + "create function public.my_name() returns text language sql security definer as $$\n"
            + "  select raw_user_meta_data ->> 'full_name' from auth.users where id = auth.uid()\n$$;\n"
        )
        self.assertEqual(rules(display_only, "VS-AUTH-003"), [])

    def test_sign_up_trigger(self) -> None:
        unsafe = [
            "new.raw_user_meta_data ->> 'full_name', new.raw_user_meta_data ->> 'role'",
            "null, coalesce(new.raw_user_meta_data ->> 'role', 'member')",
            "null, (new.raw_user_meta_data ->> 'role')::public.app_role",
            "null, case when new.raw_user_meta_data ->> 'role' in ('member', 'admin') "
            "then new.raw_user_meta_data ->> 'role' else 'member' end",
        ]
        for values in unsafe:
            (finding,) = rules(model(trigger(values)), "VS-AUTH-003")
            self.assertIn("`role`", finding.title, values)
        safe = [
            "new.raw_user_meta_data ->> 'full_name', 'member'",
            "null, case when new.raw_user_meta_data ->> 'role' in ('buyer', 'seller') "
            "then new.raw_user_meta_data ->> 'role' else 'buyer' end",
        ]
        for values in safe:
            self.assertEqual(rules(model(trigger(values)), "VS-AUTH-003"), [], values)
        guarded = trigger(
            "null, new.raw_user_meta_data ->> 'role'",
            "  if new.raw_user_meta_data ->> 'role' not in ('buyer', 'seller') then raise exception 'bad role'; end if;\n",
        )
        self.assertEqual(rules(model(guarded), "VS-AUTH-003"), [])

    def test_name_only_trigger_like_supabase_starter(self) -> None:
        sql = model(
            PROFILES
            + "create function public.handle_new_user() returns trigger language plpgsql security definer as $$\n"
            + "begin\n  insert into public.profiles (id, full_name)\n"
            + "  values (new.id, new.raw_user_meta_data->>'full_name');\n  return new;\nend;\n$$;\n"
        )
        self.assertEqual(rules(sql, "VS-AUTH-003"), [])


class FixtureTest(unittest.TestCase):
    def found(self, name: str) -> list[tuple[str, str]]:
        result = run_audit(FIXTURES / name)
        return sorted(
            (f.rule_id, f.primary.file) for f in result.findings if f.rule_id in {"VS-RLS-005", "VS-AUTH-003"}
        )

    def test_fixtures(self) -> None:
        self.assertEqual(
            self.found("v22-policy-loosened-later"),
            [
                ("VS-RLS-005", "supabase/migrations/20260201000000_seller_dashboard.sql"),
                ("VS-RLS-005", "supabase/migrations/20260210000000_receipt_access.sql"),
            ],
        )
        self.assertEqual(self.found("s22-policy-tightened-later"), [])
        self.assertEqual(
            self.found("v23-metadata-role-policy"),
            [
                ("VS-AUTH-003", "supabase/migrations/20260301000000_profiles.sql"),
                ("VS-AUTH-003", "supabase/migrations/20260302000000_grades.sql"),
                ("VS-AUTH-003", "supabase/migrations/20260302000000_grades.sql"),
            ],
        )
        self.assertEqual(self.found("s23-app-metadata-role-policy"), [])


if __name__ == "__main__":
    unittest.main()
