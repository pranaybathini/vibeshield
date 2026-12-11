# Supabase security

Reference for VS-RLS-001, VS-RLS-002, VS-STORAGE-001 and VS-RPC-001.

## How the Data API exposes tables

Tables and views in schemas exposed through the Data API (by default `public`) can be queried from the browser with the anon key. The anon key is meant to be public. Row Level Security is what stops one user reading another user's rows.

- RLS is off until a migration runs `alter table <t> enable row level security;`.
- With RLS on and no policy, the table returns nothing to `anon` and `authenticated`.
- The `service_role` key bypasses RLS completely. It must stay on the server.

## VS-RLS-001: table without RLS

Check every `create table` in an exposed schema for a matching `enable row level security`. A table created in a later migration or renamed may be missed. If the app never queries the table from the browser, it is still reachable: anyone with the anon key can call the REST endpoint directly.

Fix: enable RLS and add policies for each command the app needs.

## VS-RLS-002: policy that does not restrict to the owner

A policy restricts rows only if its `using` (and for writes, `with check`) expression ties the row to the caller. These do not:

- `using (true)` on a table that holds per-user data.
- `using (auth.uid() is not null)` or `using (auth.role() = 'authenticated')`: every signed-in user sees every row.
- An `insert` or `update` policy without `with check`, which lets a user write rows owned by someone else.

These do restrict:

- `using ((select auth.uid()) = user_id)` (the `select` wrapper is a performance best practice, not a security change).
- `using (exists (select 1 from members m where m.org_id = <table>.org_id and m.user_id = (select auth.uid())))`.
- A call to a helper function whose body does one of the above. The script resolves helpers in the migrations; check by hand if the helper lives elsewhere.

`using (true)` is correct for public data such as a product catalogue or published posts. Read what the table stores before reporting it.

Watch for permissive policies combining: Postgres ORs all permissive policies for a command, so one loose policy cancels a strict one.

## VS-STORAGE-001: storage policies

Storage objects live in `storage.objects`. A policy on that table should scope to the bucket and to the caller, usually by folder:

```sql
create policy "own files" on storage.objects for select to authenticated
using (bucket_id = 'documents' and (storage.foldername(name))[1] = (select auth.uid())::text);
```

A policy that checks only `bucket_id` lets every signed-in user read or overwrite every file in the bucket. Public buckets (`public = true`) serve files to anyone by URL regardless of `select` policies, so they must only hold public files.

## VS-RPC-001: SECURITY DEFINER functions

Functions in an exposed schema can be called through `/rest/v1/rpc/<name>`. By default `execute` is granted to `public`, which includes `anon` and `authenticated`. A `security definer` function runs as its owner, usually with RLS bypassed.

A definer function is acceptable when at least one of these holds:

- It checks the caller inside the body (`auth.uid()`, a role or membership lookup) before touching data.
- `execute` is revoked from `public`, `anon` and `authenticated` and only server code calls it.
- It is a trigger function (it cannot be called through RPC).

Also check that it sets `search_path` (for example `set search_path = ''`) so a caller cannot shadow the tables it uses.

## Manual checks the script does not make

- A `profiles.role` or `is_admin` column that the owner can update through their own `update` policy: users can promote themselves. The policy needs a `with check` that keeps the role unchanged, or the role belongs in a separate table.
- Views: views run with the owner's rights unless created `with (security_invoker = true)`.
- Realtime and broadcast channels use their own authorization.
- Policies changed in the dashboard and missing from migrations.
