# Supabase security

Reference for VS-RLS-001 to VS-RLS-004, VS-STORAGE-001, VS-RPC-001 and Edge Functions.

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

`using (true)` is correct for public data such as a product catalogue or published posts. Read what the table stores before reporting it. When a policy only requires a session, the script reports it at medium with low confidence: a chat room or team feed is meant to be read by every member, but then the policy should check membership, not just sign-in.

`supabase db pull` writes identifiers in quotes (`"auth"."uid"() = "user_id"`). The script unquotes them; if you read the dump yourself, the quoted form means the same thing.

Watch for permissive policies combining: Postgres ORs all permissive policies for a command, so one loose policy cancels a strict one.

## VS-RLS-003: the owner can change a privileged column

RLS decides which rows a statement may touch. It never restricts columns. If a user may update their own `profiles` row, they may update every column on it that the `authenticated` role holds UPDATE on, and Supabase grants UPDATE on every public table to `authenticated` by default. So this is a privilege escalation:

```sql
create policy "own profile" on profiles for update to authenticated
  using ((select auth.uid()) = id) with check ((select auth.uid()) = id);
-- profiles.is_admin is read by other policies or functions to grant access
```

The attack is one line in the browser console: `supabase.from('profiles').update({ is_admin: true }).eq('id', myId)`.

To validate, confirm three things: the column really grants something (search policies and functions for it, and app code that reads it), no column grant or trigger blocks the change (look in every migration and in the `db pull` dump if there is one), and the live database matches the migrations. Fixes, best first:

1. Move privileged data to its own table (`user_roles`, `entitlements`) with no client write policy, written only by server code or webhooks.
2. Restrict the grant: `revoke update on profiles from authenticated; grant update (display_name, avatar_url) on profiles to authenticated;`. Remember to update the list when columns are added.
3. A `before update` trigger that raises when the column changes and `auth.role() <> 'service_role'`.

A `with check` that compares the column with a subquery on the same table works but is easy to get wrong; prefer the options above.

## VS-RLS-004: public on purpose

A public-read policy exposes every column of each visible row through `select=*`, not just the ones the UI shows. Review the column list in the finding: email, phone, internal notes and payment state do not belong in a public table. Move them to an owner-only table or expose a view with the public columns.

## VS-STORAGE-001: storage policies

Storage objects live in `storage.objects`. A policy on that table should scope to the bucket and to the caller, usually by folder:

```sql
create policy "own files" on storage.objects for select to authenticated
using (bucket_id = 'documents' and (storage.foldername(name))[1] = (select auth.uid())::text);
```

A policy that checks only `bucket_id` lets every signed-in user read or overwrite every file in the bucket. Public buckets (`public = true`) serve files to anyone by URL regardless of `select` policies, so they must only hold public files.

## VS-RPC-001: SECURITY DEFINER functions

Functions in an exposed schema can be called through `/rest/v1/rpc/<name>`. Postgres grants `execute` to `public`, and Supabase's default privileges also grant it to `anon` and `authenticated` directly, so `revoke execute ... from public` on its own changes nothing for API callers. `supabase db pull` output often shows `GRANT ALL ON FUNCTION ... TO "anon"` explicitly. A `security definer` function runs as its owner, usually with RLS bypassed.

A definer function is acceptable when at least one of these holds:

- It checks the caller inside the body (`auth.uid()`, a role or membership lookup) before touching data.
- `execute` is revoked from `public`, `anon` and `authenticated` and only server code, `pg_cron` or another definer function calls it. Maintenance jobs (expire subscriptions, clean up old rows) belong here.
- It is a trigger function (it cannot be called through RPC).

Also check that it sets `search_path` (for example `set search_path = ''`) so a caller cannot shadow the tables it uses.

A definer function that takes a user ID argument and returns that user's data (`get_plan(p_user_id)`) leaks it to anyone who guesses or learns the ID. Prefer reading `auth.uid()` inside the function over accepting the ID.

## VS-STORAGE-002: signed URL for a path the caller chooses

`supabase.storage.from('docs').createSignedUrl(body.path, 60)` with the service-role client signs any file in the bucket: the caller only needs to guess or list another user's path. Safe shapes: read the path from a row the caller owns (`select file_path from documents where id = $1 and user_id = auth.uid()`), or build it from the verified user ID (`${user.id}/${name}`) and reject `..`. With the user's own client, storage policies apply and the finding does not hold.

## VS-AUTH-003: roles in user_metadata

`user_metadata` (`raw_user_meta_data` in SQL) is set by the user: `supabase.auth.updateUser({ data: { role: 'admin' } })` works from the browser with the anon key. Any decision on `user.user_metadata.role`, `is_admin`, `plan` or `tier`, in code, in a policy (`auth.jwt() -> 'user_metadata'`), in a helper function or in a trigger that copies it into `profiles.role`, can be granted by the user to themselves. Use `app_metadata` (only the service role can write it) or a column the user cannot update. Display-only uses (a name, an avatar) are fine.

## VS-RLS-005: a later migration loosens a policy

Migrations run in order, and permissive policies are OR-ed together. A later `create policy ... using (true)` on a table that an earlier migration scoped to `auth.uid() = user_id` opens every row, even though the first policy is still there; a `drop policy` followed by a looser `create policy` replaces it outright. Read the policies in their final state: list every policy left on the table after the last migration, for each command. A later policy that only denies (`using (false)`) or adds a deliberately public view of flagged rows (`published = true`) is not reported.

## Edge Functions

Every function in `supabase/functions/<name>/index.ts` is a public HTTPS endpoint. With `verify_jwt = true` (the default) the gateway accepts any valid project JWT, and the public anon key is one. So `verify_jwt` proves the caller knows the anon key, nothing more.

- A function that acts for a user must call `supabase.auth.getUser(token)` (or `getClaims`) and use the returned ID, never one from the request body.
- A function meant for cron or a webhook must check a secret that only the caller has: a header compared with `Deno.env.get('CRON_SECRET')`, or the provider's signature. Prefer a constant-time comparison.
- A function that is public by design (a contact form, a newsletter sign-up) should still limit what it does per request and per IP. Review one-time codes in such flows: a short code checked against every pending request can be brute-forced.

## Manual checks the script does not make

- Privilege columns with names the script does not recognise (`flags`, `tier_code`), and `jsonb` settings columns that hold roles.
- Views: views run with the owner's rights unless created `with (security_invoker = true)`.
- Realtime and broadcast channels use their own authorization.
- Policies changed in the dashboard and missing from migrations.
