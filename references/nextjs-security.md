# Next.js security for Supabase apps

Reference for VS-KEY-001, VS-HARDEN-001, VS-AUTH-001 and VS-AUTH-002.

## What runs where

| Code | Runs on | Callable by anyone? |
|---|---|---|
| `app/**/route.ts` handlers (GET, POST, ...) | server | yes, by HTTP |
| Server actions (`'use server'`) | server | yes, by POST with the action ID |
| `pages/api/**` | server | yes, by HTTP |
| Server components | server | indirectly, by rendering the page |
| `middleware.ts` | edge/server | runs before matching requests |
| `'use client'` components and everything they import | browser | the code is public |

Server actions are public HTTP endpoints. A server action called only from an admin page is still callable by anyone who finds its ID, so it needs its own authentication and authorization.

## VS-KEY-001: service-role key in the browser

Next.js inlines every `NEXT_PUBLIC_*` variable into the client bundle at build time. The key reaches the browser if:

- an environment variable with the service-role key has a `NEXT_PUBLIC_` name, or
- a client component, or a module it imports, reads the key or imports the admin client, or
- the key is hard-coded in source. Supabase service-role JWTs carry `"role":"service_role"`; new-style secret keys start with `sb_secret_`.

Anon keys (`"role":"anon"`) and publishable keys (`sb_publishable_`) are safe to expose.

Fix: rename to a non-public variable (`SUPABASE_SERVICE_ROLE_KEY`), rotate the key, and keep the admin client in a module that imports `server-only`.

## VS-HARDEN-001: `server-only`

`import 'server-only'` at the top of the admin client module makes the build fail if a client component imports it. It is defence in depth, so the finding is an improvement, not a vulnerability.

## VS-AUTH-001: no authentication on a privileged path

Look for route handlers and actions that use a service-role client, or change data, and never call `supabase.auth.getUser()` / `getClaims()` or an equivalent verified check on the path. Middleware counts only if its `matcher` covers the route and it rejects the request (not just redirects page navigations).

A check in a client component (`if (user.role !== 'admin') return null`) hides the button; it does not protect the endpoint.

## VS-AUTH-002: `getSession()` on the server

`supabase.auth.getSession()` reads the session from cookies without verifying it. On the server, a forged cookie can claim to be any user. Use `getUser()` (asks the Auth server) or `getClaims()` (verifies the JWT signature) for any authorization decision. In the browser `getSession()` is fine. A file without `'use client'` is not necessarily server code: Pages Router pages, zustand or Redux stores and React contexts run in the browser. Only `getServerSideProps`, API routes, middleware and modules that read cookies through `next/headers` or a server Supabase client run on the server.

## Webhooks

Routes that receive webhooks (Stripe, GitHub, Supabase) often run without a user session. They are safe when they verify the provider's signature before acting, for example `stripe.webhooks.constructEvent(body, signature, secret)`. The script skips routes with a recognisable signature check; confirm the check happens before any database write.

## Payments (VS-PAY-001, VS-PAY-002)

- **Webhooks.** A Stripe webhook must read the raw body (`await req.text()`, not `req.json()`) and pass it with the `stripe-signature` header to `stripe.webhooks.constructEvent` before it trusts `event.type`. Without that, anyone can POST `{"type":"checkout.session.completed", ...}` and upgrade an account for free. Confirm the check runs before the first database write, and that the secret comes from the environment. Other providers (Lemon Squeezy, Paddle, Polar) sign with HMAC: look for `createHmac` plus `timingSafeEqual` on the header.
- **Amounts.** The server decides what something costs. `unit_amount`, `amount` and `price_data` must come from a server-side table, the database or a Stripe Price ID the server picked, never from `req.json()` or form data. A client that sends a plan name or a Price ID is fine only when the server checks it against an allow-list. When validating, change the amount in the request and confirm the Checkout page still shows the real price.

## Provider secrets in the browser (VS-KEY-002)

Anything prefixed `NEXT_PUBLIC_` is inlined into the JavaScript bundle at build time. An OpenAI, Anthropic or Stripe secret key there is public, whatever the code does with it, and `dangerouslyAllowBrowser: true` is the SDK's own warning that the key ships to users. The fix is to call the provider from a route handler or server action and rotate the key, because it has already been published with every deploy. Publishable keys (`pk_live_`, `NEXT_PUBLIC_STRIPE_PUBLISHABLE_KEY`) and the Supabase anon key are meant to be public.

## Rate limits on costly endpoints (VS-RATE-001)

An AI route or an email or SMS route without a limit lets one person spend the owner's money: a loop calling `/api/generate` with the largest model, or a contact form that sends a thousand emails. Look for a limiter on the same path (`@upstash/ratelimit`, a database counter, a credits check that runs before the provider call) or in `middleware.ts` with a matcher that covers the route. A platform limit (Vercel Firewall, an API gateway) does not show in the code, so ask before you clear it. Also check that the client cannot pick the model or `max_tokens`.

## VS-AUTH-004: secret check skipped when it is missing

`if (header && header !== process.env.CRON_SECRET) return 401` lets a request with no header straight through, and `if (secret) { ...compare... }` does the same when the environment variable was never set (`Deno.env.get('X') ?? ''`). Both look like protection. The safe shape rejects unless the header is present, the secret is configured and the two match: `if (!secret || header !== `Bearer ${secret}`) return 401`. The "secret not configured" variant is reported at medium: confirm whether the variable is set in every environment before you raise it.

## VS-XSS-001: raw HTML

`dangerouslySetInnerHTML={{ __html: value }}` with a value a user wrote (a bio, a comment, a product description saved by a seller) runs their script in every viewer's session. Markdown rendered with `marked` or `remark-html` without sanitizing is the same bug. Safe shapes: render the text as a child (`{value}`), or pass it through DOMPurify (`isomorphic-dompurify` on the server) or `sanitize-html` first. A hand-written `replace(/</g, '&lt;')` that escapes `<`, `>`, `&` and `"` is fine; one that only strips `<script>` is not.

## VS-SSRF-001: server fetches a URL the caller chooses

A route that does `fetch(body.url)` (link previews, "import from URL", webhooks the user configures, image proxies) can be pointed at `http://169.254.169.254/`, `http://localhost:54321` or internal services. Safe shapes: an allow-list of hosts checked on the parsed `URL` before the request, or a fixed base URL with only a path or ID from the request. Checking `startsWith('https://')` does not help. Confirm that redirects are not followed to a new host (`redirect: 'manual'`).

## VS-REDIRECT-001: redirect target from the request

`redirect(searchParams.get('next'))` after sign-in sends users to any site the link names, which makes phishing links look like your domain, and in OAuth callbacks can leak the code. Safe shape: accept only a path that starts with a single `/`, not `//` or `/\`, or build `new URL(next, origin)` and check that its origin equals yours.
