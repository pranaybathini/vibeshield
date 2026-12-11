# Supported checks

Run `python3 scripts/vibeshield.py rules` for the live list.

| Rule | Severity | Detects | Default classification |
|---|---|---|---|
| VS-RLS-001 | high | `create table` in the `public` schema with no `enable row level security` in any migration | Likely (the dashboard may have enabled it) |
| VS-RLS-002 | high | Policies whose `using`/`with check` does not tie rows to `auth.uid()`, a helper function that does, or a membership lookup. A SELECT policy that only requires a session (`auth.role() = 'authenticated'`) is reported at medium with low confidence, because shared data such as a chat room is often meant to be read by every member | Likely |
| VS-RLS-003 | critical | An owner UPDATE or INSERT policy on a table with a privilege column (`is_admin`, `role`, `permissions`, ...) where `authenticated` keeps table-wide UPDATE and no column grant, `with check` clause or BEFORE trigger protects the column. Billing and status columns (`is_pro`, `plan`, `credits`, `verified`, `banned`) count only on user tables (`profiles`, `accounts`, `members`, ...) and are reported at high | Likely |
| VS-RLS-004 | low | A SELECT policy that is public on purpose, by its name ("public", "everyone", "anyone") or a visibility filter (`published`, `is_public`, ...). Lists the columns every caller receives (improvement) | Confirmed |
| VS-AUTHZ-001 | high | Service-role query filtered by an ID from the request with no ownership or membership check on the path | Likely |
| VS-AUTHZ-002 | high | Owner filter (`user_id`, `owner_id`, ...) whose value comes from the request | Likely |
| VS-AUTHZ-003 | high | Tenant filter (`org_id`, `tenant_id`, ...) from the request with no membership lookup | Likely |
| VS-AUTH-001 | critical | Route handler, server action, `pages/api` handler or Supabase Edge Function (`supabase/functions/<name>/index.ts`, `Deno.serve` or `serve`) that uses a service-role client and has no authentication on the path (client-side role checks are shown as evidence). Edge Functions are reported at high unless the request decides which rows are written | Likely |
| VS-AUTH-002 | medium | `auth.getSession()` in code that runs on the server: routes, actions, middleware, server components, Edge Functions, `getServerSideProps`, and modules that import `next/headers` or a server Supabase client. Pages Router pages, stores and contexts run in the browser and are skipped | Likely |
| VS-KEY-001 | critical | Service-role key in a `NEXT_PUBLIC_` variable, a hard-coded service-role JWT or `sb_secret_` key, or a client component that reads the key or imports the admin client. The Supabase CLI's published local-development keys (`iss: supabase-demo`) are ignored | Confirmed for public variables and literals, Likely otherwise |
| VS-STORAGE-001 | high | `storage.objects` policies scoped only by bucket, not by owner. SELECT on a public bucket is skipped; SELECT whose policy name says it is public becomes a low improvement | Likely |
| VS-RPC-001 | high | `security definer` functions that read or write a table, check no `auth.uid()` or role, and are still executable by anon or authenticated. `revoke ... from public` alone does not count, because Supabase grants EXECUTE to both roles directly. Trigger functions are skipped. Read-only functions are reported at medium | Likely |
| VS-HARDEN-001 | low | Admin client module without `import 'server-only'` (improvement) | Confirmed |

## Recognised controls

The tracer treats these as protection on a path:

- `supabase.auth.getUser()` and `getClaims()` (verified identity).
- An owner filter whose value is the verified user's ID.
- A lookup in a table whose name contains `member`, filtered by the verified user.
- A role read from the database for the verified user and compared before the query.
- A comparison between a fetched row's owner column and the verified user.
- A webhook signature check (`constructEvent`, `verifySignature`, `verifyWebhook`, `timingSafeEqual`, or reading a `*signature` header) for routes without a session.
- A shared secret from the environment (`*_SECRET`, `*_TOKEN`, the service-role key) compared with a request value, the usual guard on cron and webhook Edge Functions.

For VS-RLS-003, a column counts as protected by a column-level grant that leaves it out after `revoke update`, a `with check` clause that mentions it, or a BEFORE UPDATE/INSERT trigger whose function reads `new.<column>` or `old.<column>`.

## SQL sources

Hand-written migrations and `supabase db pull` / `pg_dump` output are both parsed: quoted identifiers, `ALTER TABLE ... ADD CONSTRAINT ... FOREIGN KEY`, `GRANT`/`REVOKE` on tables, columns and functions, `CREATE TRIGGER`, and `(select auth.uid())` wrappers are normalised before the checks run.

## Optional scanners

Used only when already installed and when `--scanners` allows them. Results are classified "Unverified" and deduplicated with each other and with built-in findings.

| Scanner | Command VibeShield runs | Network |
|---|---|---|
| Semgrep | `semgrep scan --config p/typescript --config p/javascript --json --metrics=off` | Downloads the rule packs from the Semgrep registry |
| Gitleaks | `gitleaks dir --redact --report-format json --exit-code 0` | None |
| Trivy | `trivy fs --scanners vuln,secret,misconfig --format json` | Downloads its vulnerability database |
| OSV-Scanner | `osv-scanner scan source --recursive --format json` | Queries the OSV API with package names and versions (not source code) |

Use `--scanners none` (the default) to avoid all network access.
