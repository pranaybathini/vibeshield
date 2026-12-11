"""Rule catalogue: the fixed text behind each VibeShield check."""

from __future__ import annotations

from dataclasses import dataclass


@dataclass(frozen=True)
class Rule:
    id: str
    title: str
    category: str
    severity: str
    root_cause: str
    attack_scenario: str
    impact: str
    remediation: str
    verification: str
    references: tuple[str, ...]


OWASP_A01 = "OWASP Top 10 A01:2021 Broken Access Control"
API1 = "OWASP API Security Top 10 API1:2023 Broken Object Level Authorization"

RULES: dict[str, Rule] = {
    r.id: r
    for r in (
        Rule(
            "VS-RLS-001",
            "Table exposed through the Data API without Row Level Security",
            "rls",
            "high",
            "The table is created in the public schema, which Supabase exposes over its REST "
            "and GraphQL APIs, but no migration enables Row Level Security on it.",
            "Anyone holding the public anon key (it ships in every browser bundle) calls "
            "/rest/v1/<table> directly and reads or modifies every row.",
            "All rows of the table can be read and, depending on grants, written by any client.",
            "Add `alter table <table> enable row level security;` and owner-scoped policies "
            "such as `using ((select auth.uid()) = user_id)`.",
            "With the anon key and a second test user, request /rest/v1/<table>?select=* and "
            "confirm only the caller's rows come back.",
            ("CWE-284", OWASP_A01, "https://supabase.com/docs/guides/database/postgres/row-level-security"),
        ),
        Rule(
            "VS-RLS-002",
            "Row Level Security policy does not restrict rows to their owner",
            "rls",
            "high",
            "The table has an owner or tenant column, but this policy's expression does not "
            "compare it with the caller's identity (for example `using (true)` or "
            "`auth.uid() is not null`).",
            "A signed-in attacker queries the table through the Data API and receives, or "
            "changes, rows that belong to other users.",
            "Cross-user data exposure or tampering for every row the policy covers.",
            "Scope the policy to the owner: `using ((select auth.uid()) = user_id)` and the same "
            "expression in `with check` for insert and update.",
            "As user B, select, update or insert a row whose owner column is user A and confirm "
            "the request is refused.",
            ("CWE-639", OWASP_A01, "https://supabase.com/docs/guides/database/postgres/row-level-security"),
        ),
        Rule(
            "VS-RLS-003",
            "Row owner can write a column that grants privileges or paid features",
            "rls",
            "critical",
            "An UPDATE (or INSERT) policy lets the owner write their own row, and the role "
            "`authenticated` holds table-wide UPDATE. RLS decides which rows a user may change, "
            "never which columns, so a column such as is_admin, role or is_pro on that row is "
            "writable by its owner unless a column grant or a trigger says otherwise.",
            "A signed-in user runs `supabase.from('<table>').update({ is_admin: true }).eq('id', "
            "<their id>)` from the browser console. The policy passes because it is their row.",
            "Privilege escalation to whatever the column controls: admin-only policies and "
            "functions, or paid features without paying.",
            "Move privileged flags to a table the client cannot write (for example `user_roles` "
            "with no client UPDATE policy), or restrict the grant: `revoke update on <table> "
            "from authenticated; grant update (display_name, avatar_url) on <table> to "
            "authenticated;`. A BEFORE UPDATE trigger that rejects changes to the column when "
            "`auth.role() <> 'service_role'` also works.",
            "As an ordinary user, PATCH /rest/v1/<table>?id=eq.<your id> with the privileged "
            "column set and confirm Postgres returns a permission error (42501).",
            (
                "CWE-269",
                "CWE-915",
                OWASP_A01,
                "https://supabase.com/docs/guides/database/postgres/column-level-security",
            ),
        ),
        Rule(
            "VS-RLS-004",
            "Table is readable by everyone; confirm every column is meant to be public",
            "rls",
            "low",
            "A SELECT policy deliberately opens rows to every caller (its name or a visibility "
            "flag says so). RLS filters rows, not columns, so every column on a visible row is "
            "returned, including ones the UI never shows.",
            "Anyone with the anon key requests /rest/v1/<table>?select=* and reads columns the "
            "product never displays, such as email, phone or internal notes.",
            "Exposure of whichever columns were not meant to be public.",
            "Keep public columns in this table and move private ones to a separate owner-only "
            "table, or expose a view with only the public columns.",
            "Request /rest/v1/<table>?select=* with the anon key and review every returned column.",
            ("CWE-200", "https://supabase.com/docs/guides/database/postgres/row-level-security"),
        ),
        Rule(
            "VS-AUTHZ-001",
            "Object fetched by a client-supplied ID without an ownership check (IDOR)",
            "idor",
            "high",
            "A server entry point uses a Supabase client that bypasses RLS (service role) and "
            "looks a record up by an ID taken from the request, but nothing on the traced path "
            "checks that the record belongs to the signed-in user.",
            "A signed-in attacker changes the ID in the URL or request body to another user's "
            "record ID and receives or modifies that record.",
            "Any record of this type can be read or changed by any authenticated user.",
            "Filter by the caller as well as the ID (`.eq('id', id).eq('user_id', user.id)`), "
            "or switch to the user-scoped client so RLS policies apply.",
            "Create records as user A, request one as user B with A's ID, and confirm a 403 or 404.",
            ("CWE-639", API1, OWASP_A01),
        ),
        Rule(
            "VS-AUTHZ-002",
            "Ownership filter trusts a user ID supplied by the client",
            "identity",
            "high",
            "The query filters on an ownership column, but the value comes from the request "
            "(body, query string, form data or action argument) rather than from the "
            "authenticated session, and it is never compared with the session user.",
            "An attacker sends someone else's user ID in the request and acts on that user's data.",
            "Full access to another user's data for the affected operation.",
            "Derive the user ID from `supabase.auth.getUser()` on the server and ignore any "
            "client-supplied user ID, or reject requests where they differ.",
            "Send a request with another user's ID while signed in as yourself and confirm it is refused.",
            ("CWE-639", "CWE-807", API1),
        ),
        Rule(
            "VS-AUTHZ-003",
            "Tenant ID from the request is used without a membership check",
            "cross-tenant",
            "high",
            "The handler filters by a tenant column (org, team or workspace) using a value from "
            "the request and a client that bypasses RLS, without checking that the caller "
            "belongs to that tenant.",
            "A user of one organisation passes another organisation's ID and reads or changes its data.",
            "Cross-tenant data leakage across every tenant the attacker can name.",
            "Check membership first (for example query `memberships` for the caller and tenant), "
            "or use the user-scoped client with tenant-aware RLS policies.",
            "As a member of org A, request org B's data and confirm the request is refused.",
            ("CWE-639", "CWE-284", OWASP_A01),
        ),
        Rule(
            "VS-AUTH-001",
            "Privileged server entry point performs no authentication",
            "authentication",
            "critical",
            "A route handler, server action or Supabase Edge Function uses a client that "
            "bypasses RLS but never verifies who is calling it. Server actions, route handlers "
            "and Edge Functions are public HTTP endpoints even when the UI hides them; an Edge "
            "Function accepts the public anon key as its bearer token by default.",
            "An attacker calls the endpoint or server action directly (no UI needed) and "
            "performs the privileged operation.",
            "Unauthenticated access to privileged reads or writes.",
            "Call `supabase.auth.getUser()` at the start of the handler, reject anonymous callers, "
            "and check the caller's role or ownership on the server. For a function meant for "
            "cron or webhooks only, compare a shared secret from the environment in constant time.",
            "Call the endpoint without a session cookie and confirm it returns 401.",
            ("CWE-306", "CWE-602", OWASP_A01),
        ),
        Rule(
            "VS-AUTH-002",
            "Server-side code trusts the unverified session from getSession()",
            "authentication",
            "medium",
            "On the server, `supabase.auth.getSession()` reads the session from cookies without "
            "revalidating the JWT with Supabase Auth. Supabase advises using `getUser()` (or "
            "`getClaims()`) for authorization decisions in server code.",
            "An attacker who can present a forged or stale session cookie passes the check and "
            "reaches the protected route or data.",
            "Authentication bypass for whatever the check protects.",
            "Use `supabase.auth.getUser()` (or `getClaims()`) for server-side authorization.",
            "Send a request with a tampered session cookie and confirm it is rejected.",
            ("CWE-287", "https://supabase.com/docs/guides/auth/server-side/nextjs"),
        ),
        Rule(
            "VS-KEY-001",
            "Supabase service-role key can reach the browser",
            "secrets",
            "critical",
            "The service-role key bypasses all Row Level Security. Here it is either prefixed "
            "with NEXT_PUBLIC_ (Next.js inlines those into client bundles), used from a "
            "client component, or hardcoded in source.",
            "An attacker reads the key from the JavaScript bundle or repository and calls the "
            "Supabase API with full database privileges.",
            "Complete read and write access to the database and storage.",
            "Rotate the key now, keep it in a server-only variable without the NEXT_PUBLIC_ "
            "prefix, and add `import 'server-only'` to the module that creates the admin client.",
            "Build the app and search the .next/static output for the key; it must not appear.",
            ("CWE-798", "CWE-200", "https://supabase.com/docs/guides/api/api-keys"),
        ),
        Rule(
            "VS-STORAGE-001",
            "Storage policy is not scoped to the object owner",
            "storage",
            "high",
            "A policy on storage.objects allows access based only on the bucket (or nothing), "
            "without tying objects to the caller (owner, folder name or membership).",
            "A signed-in attacker lists, downloads, overwrites or deletes other users' files in the bucket.",
            "Exposure or tampering of every file in the bucket.",
            "Scope the policy to the caller, for example `(storage.foldername(name))[1] = (select auth.uid())::text`.",
            "As user B, try to download and overwrite a file uploaded by user A and confirm both fail.",
            ("CWE-284", OWASP_A01, "https://supabase.com/docs/guides/storage/security/access-control"),
        ),
        Rule(
            "VS-RPC-001",
            "SECURITY DEFINER function callable by clients without an authorization check",
            "rpc",
            "high",
            "The function runs with its owner's privileges (bypassing RLS), is exposed through "
            "the Data API as an RPC, is not revoked from anon or authenticated, and never checks "
            "auth.uid() or a role.",
            "Any client calls /rest/v1/rpc/<function> with arbitrary arguments, for example another user's ID.",
            "Whatever the function reads or changes is open to every client.",
            "Use SECURITY INVOKER where possible. Otherwise check `auth.uid()` inside the "
            "function, pin `set search_path = ''`, and for maintenance jobs run `revoke execute "
            "on function <name> from public, anon, authenticated`.",
            "Call the RPC as an unrelated user with someone else's IDs and confirm it raises an error.",
            ("CWE-862", OWASP_A01, "https://supabase.com/docs/guides/database/functions"),
        ),
        Rule(
            "VS-HARDEN-001",
            "Service-role client module is not marked server-only",
            "hardening",
            "low",
            "The module that creates the service-role client does not import 'server-only', "
            "so nothing stops a future client component from importing it.",
            "A later change imports the admin client into a client component and the bundler "
            "includes it in browser code.",
            "Defence in depth only; no exposure exists today.",
            "Add `import 'server-only'` at the top of the module.",
            "Import the module from a 'use client' file and confirm the build fails.",
            ("CWE-200", "https://nextjs.org/docs/app/getting-started/server-and-client-components"),
        ),
        Rule(
            "VS-PAY-001",
            "Payment webhook accepted without signature verification",
            "payments",
            "high",
            "The webhook endpoint parses the event from the request body and acts on it (marks "
            "an order paid, upgrades a plan, grants credits) without verifying the provider's "
            "signature. Reading the `stripe-signature` header is not verification; only "
            "`stripe.webhooks.constructEvent()` (or the provider's equivalent, or an HMAC "
            "compared with `crypto.timingSafeEqual`) proves the event came from the provider.",
            "An attacker POSTs a hand-written `checkout.session.completed` or `invoice.paid` "
            "event naming their own customer or user ID to the webhook URL, which is public and "
            "often guessable (/api/webhooks/stripe). The handler trusts it and unlocks the paid "
            "feature without any payment.",
            "Free access to paid plans, credits or goods; forged refunds or cancellations "
            "against other customers; corrupted billing records.",
            "Read the raw body with `await request.text()` and pass it, the `stripe-signature` "
            "header and the endpoint secret (`STRIPE_WEBHOOK_SECRET`) to "
            "`stripe.webhooks.constructEvent()`; return 400 when it throws. For Svix or Standard "
            "Webhooks providers call `new Webhook(secret).verify(body, headers)`. Act only on "
            "the verified event, and re-read amounts and status from the provider's API when "
            "they matter.",
            "POST a fabricated event without a signature header (or with a wrong one) to the "
            "endpoint and confirm it returns 400 and changes nothing; replay a real event with "
            "`stripe trigger` and confirm it is accepted.",
            (
                "CWE-345",
                "CWE-347",
                "https://docs.stripe.com/webhooks#verify-events",
                "https://www.standardwebhooks.com/",
            ),
        ),
        Rule(
            "VS-PAY-002",
            "Payment amount taken from the client",
            "payments",
            "high",
            "The server creates a Stripe charge (Checkout Session, PaymentIntent, Price or "
            "invoice item) with `unit_amount`, `amount` or `price_data` built from values the "
            "request supplies. Anything in the request body, form data, query string or server "
            "action arguments is chosen by the caller, so the caller sets the price.",
            "An attacker edits the request in the browser's network tools (or calls the server "
            "action directly) and sends `unit_amount: 1` for an expensive item. Stripe charges "
            "one cent and the order is fulfilled as paid.",
            "Goods, credits or subscriptions bought at any price the attacker picks, including "
            "the provider's minimum charge.",
            "Accept only identifiers and quantities from the client. Look the price up on the "
            "server: pass a Stripe `price` ID from a server-side map or read the amount from "
            "your database (`select price_cents from products where id = ...`). Validate "
            "quantities against sensible bounds.",
            "Send the checkout request with a changed amount (for example 1) and confirm the "
            "created Checkout Session or PaymentIntent still shows the catalogue price.",
            (
                "CWE-602",
                "CWE-472",
                "https://docs.stripe.com/api/checkout/sessions/create",
                "https://docs.stripe.com/products-prices/how-products-and-prices-work",
            ),
        ),
        Rule(
            "VS-KEY-002",
            "Third-party secret exposed to the browser",
            "secrets",
            "high",
            "A secret API key for a paid or privileged service (an AI model provider, Stripe, "
            "an email or SMS service) is given a public prefix (NEXT_PUBLIC_, VITE_, "
            "EXPO_PUBLIC_, PUBLIC_, REACT_APP_), hardcoded in code that ships to the browser, or "
            "used from a browser SDK with `dangerouslyAllowBrowser: true`. Bundlers inline "
            "public variables into the JavaScript every visitor downloads.",
            "An attacker opens the site, searches the JavaScript bundle for the key and uses it "
            "from their own machine: running model calls on your bill, sending email or SMS "
            "from your account, or, with a Stripe secret key, issuing refunds and reading "
            "customer data.",
            "Direct financial loss and account abuse on the provider; with a live payment key, "
            "full control of the payment account. The provider may suspend the account.",
            "Rotate the key at the provider now. Rename the variable without the public prefix "
            "(for example `OPENAI_API_KEY`), read it only in server code (route handlers, "
            "server actions, a module with `import 'server-only'`), and have the browser call "
            "that server endpoint. In the browser use only keys meant to be public, such as "
            "Stripe's publishable key (pk_...).",
            "Run `next build` (or the framework's build) and search the client output (for "
            "example `.next/static`) for the key's prefix; it must not appear.",
            (
                "CWE-798",
                "CWE-200",
                "https://nextjs.org/docs/app/guides/environment-variables",
                "https://help.openai.com/en/articles/5112595-best-practices-for-api-key-safety",
                "https://docs.stripe.com/keys-best-practices",
            ),
        ),
        Rule(
            "VS-RATE-001",
            "Costly endpoint without rate limiting",
            "abuse",
            "medium",
            "The server entry point calls a metered service on every request (an AI model, or "
            "an email or SMS provider) and nothing on the traced path or in middleware limits "
            "how often one caller may do so, and no credits or quota check runs first.",
            "An attacker scripts thousands of requests to the endpoint. Each one runs a model "
            "call or sends a message billed to you; an email or SMS endpoint can also be used "
            "to spam or pump premium-rate numbers from your verified sender.",
            "Unbounded provider bills, exhausted quotas that take the feature down for real "
            "users, and sender reputation damage or account suspension.",
            "Add a per-user (or per-IP for anonymous routes) limiter before the costly call, "
            "for example `@upstash/ratelimit` with a sliding window, and return 429 when it "
            "trips. For paid features, check and decrement a credits balance on the server "
            "first. Set spending limits at the provider as a backstop.",
            "Send 50 rapid requests to the endpoint and confirm later ones receive 429 without "
            "reaching the provider (check the provider's usage dashboard).",
            (
                "CWE-770",
                "CWE-799",
                "OWASP API Security Top 10 API4:2023 Unrestricted Resource Consumption",
                "https://upstash.com/docs/redis/sdks/ratelimit-ts/overview",
            ),
        ),
        Rule(
            "VS-XSS-001",
            "User content rendered as raw HTML",
            "xss",
            "high",
            "A component passes HTML built from stored or request-supplied text to "
            "`dangerouslySetInnerHTML` (or sets `innerHTML`) without escaping it first, often "
            "through a hand-written markdown or formatting helper.",
            "An attacker saves text such as `<img src=x onerror=...>` or a `javascript:` link in a "
            "field other people view. The browser of every viewer runs the script with their session.",
            "Account takeover through stolen sessions, actions performed as the victim, and "
            "defacement of shared pages.",
            "Render user text as React children, or sanitize the HTML with a maintained library such "
            "as DOMPurify (or `sanitize-html` on the server) and allow only http, https and mailto links.",
            "Save `<img src=x onerror=alert(document.domain)>` in the field and open the page as "
            "another user; no dialog should appear and the markup should show as text.",
            (
                "CWE-79",
                "OWASP Top 10 A03:2021 Injection",
                "https://react.dev/reference/react-dom/components/common#dangerously-setting-the-inner-html",
            ),
        ),
        Rule(
            "VS-SSRF-001",
            "Server fetches a URL the caller chooses",
            "ssrf",
            "high",
            "A route handler, server action or Edge Function passes a URL taken from the request "
            "to `fetch` (or an HTTP client) without restricting the host, so the server makes the "
            "request on the caller's behalf.",
            "The attacker submits `http://169.254.169.254/latest/meta-data/` or an internal service "
            "address, or a public URL that redirects there, and reads the response through the app.",
            "Access to cloud metadata credentials and internal services, and use of your server to "
            "attack or scan other hosts.",
            "Allow only the hosts the feature needs, resolve the hostname and refuse private, "
            "loopback and link-local addresses, set `redirect: 'manual'` and re-check each hop, and "
            "do not echo the upstream body back unless needed.",
            "Submit `http://127.0.0.1:` plus a local port and `http://169.254.169.254/`; both "
            "should be refused before any request leaves the server.",
            ("CWE-918", "OWASP Top 10 A10:2021 Server-Side Request Forgery"),
        ),
        Rule(
            "VS-REDIRECT-001",
            "Redirect target taken from the request",
            "auth",
            "medium",
            "A sign-in callback or route redirects to a `next`, `redirect` or `returnTo` value from "
            "the query string, checked only with `startsWith('/')` or not at all. Values such as "
            "`//evil.example` or `/\\evil.example` still leave the site.",
            "The attacker sends a real sign-in link from your domain with `next=//evil.example`. "
            "After signing in, the victim lands on a look-alike page that asks for their password "
            "or payment details.",
            "Credible phishing from your own domain; with OAuth flows it can also leak tokens.",
            "Accept only paths that start with a single `/` and not `//` or `/\\`, or match the "
            "value against a list of known paths, and build the target with `new URL(path, origin)` "
            "then check that its origin is still yours.",
            "Open the callback with `next=//example.com` and `next=https://example.com`; both "
            "should land on your own home page.",
            ("CWE-601",),
        ),
        Rule(
            "VS-STORAGE-002",
            "Signed URL created for a path the caller chooses",
            "storage",
            "high",
            "The server checks access to one record but then creates a signed URL (or downloads "
            "an object) with the service role for a storage path taken from the request, not the "
            "path stored on that record.",
            "The attacker requests a link for their own document while passing another user's "
            "file path, and receives a working download link for it.",
            "Any file in the bucket can be downloaded by any signed-in user.",
            "Read the storage path from the database row the caller is allowed to see and ignore "
            "any path in the request; keep per-user folders enforced by storage policies too.",
            "As user B, request a signed URL for your own record with user A's file path and "
            "confirm the server refuses or signs B's own file.",
            ("CWE-639", OWASP_A01, "https://supabase.com/docs/guides/storage/serving/downloads"),
        ),
        Rule(
            "VS-AUTH-003",
            "Authorization trusts user-editable metadata",
            "authz",
            "high",
            "A role or permission is read from `user_metadata` (`user.user_metadata.role`, "
            "`raw_user_meta_data`, or `auth.jwt() -> 'user_metadata'` in a policy). Users can set "
            "these fields themselves at sign-up or with `supabase.auth.updateUser`.",
            "The attacker calls `supabase.auth.updateUser({ data: { role: 'admin' } })` with the "
            "public key, signs in again and passes every check that reads that field.",
            "Privilege escalation to admin, teacher or staff features and whatever data they reach.",
            "Keep roles in a table users cannot write, or in `app_metadata` (only the service role "
            "can change it), and read them from there in code and policies.",
            "As a normal user, set `role` in user_metadata with updateUser and confirm the admin "
            "page and policy still refuse you.",
            ("CWE-269", OWASP_A01, "https://supabase.com/docs/guides/auth/managing-user-data"),
        ),
        Rule(
            "VS-AUTH-004",
            "Secret check skipped when the header is missing",
            "auth",
            "high",
            "A cron, webhook or internal route compares a header with a secret only when the "
            "header is present (for example `if (auth && auth !== secret)`), so a request without "
            "the header passes.",
            "The attacker calls the route with no Authorization header and runs the job: mass "
            "emails, credit resets, data exports or whatever the route does with the service role.",
            "Anyone on the internet can trigger the privileged job as often as they like.",
            "Reject unless the header is present and equal: `if (auth !== `Bearer ${secret}`)` "
            "with the secret required at start-up, ideally compared in constant time.",
            "Call the route with no Authorization header and with a wrong one; both should get 401.",
            ("CWE-287", "CWE-306"),
        ),
        Rule(
            "VS-RLS-005",
            "Later migration loosens an owner-scoped policy",
            "rls",
            "high",
            "An earlier migration scoped this table's policy to the caller, but a later migration "
            "drops or replaces it with one that no longer checks who the caller is, or adds a second "
            "permissive policy that does not (permissive policies are OR-ed together).",
            "A signed-in user, or anyone with the anon key, queries the table through the Data API "
            "and receives rows the original policy hid.",
            "Cross-user or cross-tenant data exposure that the earlier migration had prevented.",
            "Keep the caller check in the new policy (for example add `and is_member(org_id)` or "
            "`owner_id = (select auth.uid())`), or make extra conditions RESTRICTIVE.",
            "As a user outside the owning tenant, select from the table and confirm no foreign rows come back.",
            ("CWE-284", OWASP_A01, "https://supabase.com/docs/guides/database/postgres/row-level-security"),
        ),
    )
}
