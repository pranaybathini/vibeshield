from __future__ import annotations

import unittest
from pathlib import Path

from tests.helpers import make_tree
from vibeshield.sqlmodel import load_sql

SQL = """
-- create table public.ignored (id int);
create table if not exists public.notes (
  id uuid primary key,
  user_id uuid not null references auth.users (id),
  body text,
  constraint body_len check (char_length(body) < 500)
);
alter table public.notes enable row level security;
create policy "own notes" on public.notes for select to authenticated
  using ((select auth.uid()) = user_id);
create policy "signed in" on public.notes for update to authenticated
  using (auth.uid() is not null) with check (true);
create function public.is_member(o uuid) returns boolean language sql security definer as $$
  select exists (select 1 from public.members where org_id = o and user_id = auth.uid());
$$;
revoke execute on function public.is_member(uuid) from anon;
insert into storage.buckets (id, name, public) values ('pics', 'pics', true);
"""


class SqlModelTest(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = make_tree({"supabase/migrations/1.sql": SQL})
        root = Path(self.tmp.name)
        self.model = load_sql(root, sorted(root.rglob("*.sql")))

    def tearDown(self) -> None:
        self.tmp.cleanup()

    def test_tables_columns_and_rls(self) -> None:
        self.assertNotIn("public.ignored", self.model.tables)
        notes = self.model.table("notes")
        assert notes is not None
        self.assertTrue(notes.rls_enabled)
        self.assertEqual([c.name for c in notes.columns], ["id", "user_id", "body"])
        self.assertEqual(notes.owner_columns(), ["user_id"])
        self.assertEqual(notes.line, 2)

    def test_policies(self) -> None:
        own, signed_in = self.model.policies_for("notes")
        self.assertEqual(own.command, "select")
        self.assertEqual(own.roles, ["authenticated"])
        self.assertTrue(self.model.is_restrictive(own.using))
        self.assertFalse(self.model.is_restrictive(signed_in.using))
        self.assertFalse(self.model.is_restrictive(signed_in.check))

    def test_helper_functions_count_as_restrictive(self) -> None:
        self.assertTrue(self.model.is_restrictive("public.is_member(org_id)"))
        self.assertFalse(self.model.is_restrictive("true"))
        self.assertFalse(self.model.is_restrictive(None))

    def test_functions_revokes_and_buckets(self) -> None:
        func = self.model.functions["is_member"]
        self.assertTrue(func.security_definer)
        self.assertEqual(func.returns, "boolean")
        self.assertEqual(func.revoked_from, {"anon"})
        self.assertTrue(self.model.buckets["pics"].public)

    def test_storage_folder_expression(self) -> None:
        expr = "bucket_id = 'x' and (storage.foldername(name))[1] = (select auth.uid())::text"
        self.assertTrue(self.model.is_restrictive(expr))


if __name__ == "__main__":
    unittest.main()
