# Supported checks

Run `python3 scripts/vibeshield.py rules` for the live list.

| Rule | Severity | Detects | Default classification |
|---|---|---|---|
| <a id="vs-rls-001"></a>VS-RLS-001 | high | `create table` in the `public` schema with no `enable row level security` in any migration | Likely (the dashboard may have enabled it) |
| <a id="vs-rls-002"></a>VS-RLS-002 | high | Policies whose `using`/`with check` does not tie rows to `auth.uid()`, a helper function that does, or a membership lookup. A SELECT policy that only requires a session (`auth.role() = 'authenticated'`) is reported at medium with low confidence, because shared data such as a chat room is often meant to be read by every member | Likely |
| <a id="vs-rls-003"></a>VS-RLS-003 | critical | An owner UPDATE or INSERT policy on a table with a privilege column (`is_admin`, `role`, `permissions`, ...) where `authenticated` keeps table-wide UPDATE and no column grant, `with check` clause or BEFORE trigger protects the column. Billing and status columns (`is_pro`, `plan`, `credits`, `verified`, `banned`) count only on user tables (`profiles`, `accounts`, `members`, ...) and are reported at high | Likely |
| <a id="vs-rls-004"></a>VS-RLS-004 | low | A SELECT policy that is public on purpose, by its name ("public", "everyone", "anyone") or a visibility filter (`published`, `is_public`, ...). Lists the columns every caller receives (improvement) | Confirmed |
| <a id="vs-authz-001"></a>VS-AUTHZ-001 | high | Service-role query filtered by an ID from the request with no ownership or membership check on the path | Likely |
| <a id="vs-authz-002"></a>VS-AUTHZ-002 | high | Owner filter (`user_id`, `owner_id`, ...) whose value comes from the request | Likely |
| <a id="vs-authz-003"></a>VS-AUTHZ-003 | high | Tenant filter (`org_id`, `tenant_id`, ...) from the request with no membership lookup | Likely |
| <a id="vs-auth-001"></a>VS-AUTH-001 | critical | Route handler, server action, `pages/api` handler or Supabase Edge Function (`supabase/functions/<name>/index.ts`, `Deno.serve` or `serve`) that uses a service-role client and has no authentication on the path (client-side role checks are shown as evidence). Edge Functions are reported at high unless the request decides which rows are written | Likely |
| <a id="vs-auth-002"></a>VS-AUTH-002 | medium | `auth.getSession()` in code that runs on the server: routes, actions, middleware, server components, Edge Functions, `getServerSideProps`, and modules that import `next/headers` or a server Supabase client. Pages Router pages, stores and contexts run in the browser and are skipped | Likely |
| <a id="vs-key-001"></a>VS-KEY-001 | critical | Service-role key in a `NEXT_PUBLIC_` variable, a hard-coded service-role JWT or `sb_secret_` key, or a client component that reads the key or imports the admin client. The Supabase CLI's published local-development keys (`iss: supabase-demo`) are ignored | Confirmed for public variables and literals, Likely otherwise |
| <a id="vs-storage-001"></a>VS-STORAGE-001 | high | `storage.objects` policies scoped only by bucket, not by owner. SELECT on a public bucket is skipped; SELECT whose policy name says it is public becomes a low improvement | Likely |
| <a id="vs-rpc-001"></a>VS-RPC-001 | high | `security definer` functions that read or write a table, check no `auth.uid()` or role, and are still executable by anon or authenticated. `revoke ... from public` alone does not count, because Supabase grants EXECUTE to both roles directly. Trigger functions are skipped. Read-only functions are reported at medium | Likely |
| <a id="vs-key-002"></a>VS-KEY-002 | high (critical for live Stripe keys) | A provider secret behind a public prefix (`NEXT_PUBLIC_`, `VITE_`, `EXPO_PUBLIC_`, `PUBLIC_`, `REACT_APP_`) in `.env*` files or code: OpenAI, Anthropic, Gemini, Groq, Mistral, Cohere, Replicate, DeepSeek, ElevenLabs, Stripe secret keys, Resend, SendGrid, Twilio and similar. Also literal `sk_live_`, `rk_live_`, `sk-ant-` and `sk-proj-` keys in client components or what they import, and `dangerouslyAllowBrowser: true`. Publishable keys and names containing `PUBLISHABLE`, `ANON`, `SITE_KEY` or `CLIENT_ID` are skipped | Confirmed for env files and literals, Likely otherwise |
| <a id="vs-pay-001"></a>VS-PAY-001 | high (critical when the handler writes with the service role) | An unauthenticated route, `pages/api` handler or Edge Function that handles payment events (path contains `webhook` plus a payment signal such as `checkout.session.completed`, `invoice.paid` or Stripe in the file) with no signature check: `constructEvent`, `.verify(` (svix, Standard Webhooks), `createHmac` with `timingSafeEqual`, or a shared-secret comparison. Replaces VS-AUTH-001 for that entry point | Likely |
| <a id="vs-pay-002"></a>VS-PAY-002 | high | A Stripe create call (Checkout Sessions, PaymentIntents, Prices, Invoice Items, Subscriptions, Payment Links) whose `unit_amount`, `amount`, `price_data` or `line_items` come from the request, including through `.map()` over a request array. Values re-read from the database or looked up in a server-side table are skipped | Likely |
| <a id="vs-rate-001"></a>VS-RATE-001 | medium (high when unauthenticated) | A server entry point that calls an AI model (`chat.completions`, `responses`, `messages.create`, AI SDK `generateText`/`streamText`/`generateObject`, `generateContent`, image generation) or sends email or SMS, with no rate limiter (`@upstash/ratelimit`, `ratelimit`, `limiter`, `throttle`) or credits/quota check on the path or in middleware | Likely, low confidence |
| <a id="vs-rls-005"></a>VS-RLS-005 | high | A policy in a later migration that applies to the same table and command as an earlier owner-scoped policy and has no caller check, or checks the caller against the wrong rows (an `exists` on another table that is never tied to this row). The finding points at the `drop policy` when the scoped one was replaced. Deny-all policies and public views of flagged rows are skipped, as are policies VS-RLS-002 already reports | Likely |
| <a id="vs-auth-003"></a>VS-AUTH-003 | high | A role, admin flag or plan read from `user_metadata` / `raw_user_meta_data` that decides access: in a server path (redirect, throw, 401/403, privileged write), in a policy, in a helper function a policy calls, or in a trigger that copies it into a privilege column | Likely |
| <a id="vs-auth-004"></a>VS-AUTH-004 | high (medium when only the configured secret may be empty) | A cron, webhook or internal secret compared with a request header only when the header is present (`if (h && h !== secret)`), or only when the secret is configured | Likely |
| <a id="vs-storage-002"></a>VS-STORAGE-002 | high | `createSignedUrl`/`createSignedUrls` with a service-role client and a path from the request, with no ownership lookup or user-ID prefix on the path | Likely |
| <a id="vs-xss-001"></a>VS-XSS-001 | high | `dangerouslySetInnerHTML` or rendered Markdown whose HTML comes from stored or request data with no sanitizer (DOMPurify, `sanitize-html`) or full escaping | Likely |
| <a id="vs-ssrf-001"></a>VS-SSRF-001 | high | A server-side `fetch`, `axios` or similar call whose URL or host comes from the request, with no host allow-list | Likely |
| <a id="vs-redirect-001"></a>VS-REDIRECT-001 | medium | `redirect()`, `NextResponse.redirect` or a `Location` header built from a request parameter (`next`, `returnTo`, `redirect_to`) without a same-origin check | Likely |
| <a id="vs-harden-001"></a>VS-HARDEN-001 | low | Admin client module without `import 'server-only'` (improvement) | Confirmed |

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
