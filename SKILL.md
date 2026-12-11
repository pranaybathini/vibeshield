---
name: vibeshield
description: Use when asked to audit, security-review or pentest-review a Next.js application that uses Supabase, or when checking AI-generated code for broken access control, missing Row Level Security, IDOR, cross-tenant access, client-supplied user IDs, users able to make themselves admin, a leaked service-role key, open storage buckets, unauthenticated Edge Functions, unguarded SECURITY DEFINER functions, unsigned Stripe webhooks, prices taken from the client, AI or other provider keys in the browser, AI and email endpoints with no rate limit, roles in user_metadata, optional cron secrets, XSS, SSRF, open redirects, or double-spend races on credits and coupons.
---

# VibeShield

VibeShield audits Next.js + Supabase code for the authorization mistakes that coding agents make most often. A local script does the deterministic triage; you validate each candidate by reading the code, and you write the final report.

**Core rule:** a finding is only "Confirmed" when you have traced the code path yourself and can quote the lines that prove it. Everything else is "Likely" or "Unverified". Zero findings never means the application is secure.

## Safety boundaries

- Read files only. Never run the project's code, its package scripts, migrations, `npm install`, or a dev server.
- Never install a scanner. If one is missing, say so in "Checks not possible".
- Never send source code, secrets or findings to any external service.
- Redact secrets in everything you write: show at most the first 6 characters.
- Audit only code the user owns or is authorised to test.

## Workflow

`<skill-dir>` is the directory that holds this file.

1. **Map the project.** Run `python3 <skill-dir>/scripts/vibeshield.py inventory <target>`. Note the entry points (route handlers, server actions, `pages/api`, middleware, `supabase/functions/*`), which modules create a service-role client, and which tables have RLS and policies. If the migrations are hand-written and look incomplete, ask whether a `supabase db pull` dump exists: it holds the real grants and triggers.
2. **Run the triage.** Run `python3 <skill-dir>/scripts/vibeshield.py audit <target> --format both --output <target>/.vibeshield --scanners auto`. `auto` uses only scanners that are already installed; use `--scanners none` if the user does not want them run.
3. **Validate each candidate.** Open every file and line in the finding's evidence. Follow the call path the finding lists and look for what the script cannot see: an ownership check in a different shape, a guard in middleware, a policy defined in the dashboard instead of migrations. Load the reference that matches the rule (table below). Reclassify with `references/finding-classification.md`.
4. **Look for what triage misses.** Walk every entry point from the inventory that has no finding and check it against `references/authorization-analysis.md`. Pay attention to `.or()` and string `.filter()` expressions, raw `.rpc()` calls, Edge Functions that read a user ID from the body, and helpers the script did not resolve. For every table with an owner UPDATE policy, list its columns and ask which ones the owner must never change. For every path that spends or redeems something limited (credits, stock, coupon uses, quotas), check that the check and the change happen in one statement or one locked transaction, using `references/race-conditions.md`.
5. **Get a second opinion.** Hand every finding to a fresh reviewer (a subagent if you have one, otherwise a clean pass of your own) whose job is to disprove it, following `references/verification.md`. It writes `verdicts.json`; apply it with `audit <target> --verdicts <file>`. The tool ignores any verdict whose trace cites a file or line that does not exist. Never commit a verdicts file yourself: it can suppress findings, so a person reviews it first.
6. **Write the report** with `references/report-template.md`. Keep the five sections even when a section is empty, and keep the "Rejected by second opinion" section so the user can disagree.
7. **Offer the fixes.** For database findings, run `python3 <skill-dir>/scripts/vibeshield.py fix <target> --output <file>` and show the migration together with its re-scan line ("re-scan: N resolved, 0 introduced"). Do not apply it to any database; the user reviews and applies it. Code findings get the remediation from the report instead.

## Which reference to load

| Finding or question | Load |
|---|---|
| VS-RLS-*, VS-STORAGE-001, VS-RPC-001, Edge Functions, policies and grants | `references/supabase-security.md` |
| VS-AUTHZ-*, VS-AUTH-001, anything about "who may access this row" | `references/authorization-analysis.md` |
| VS-KEY-001, VS-HARDEN-001, VS-AUTH-002, VS-AUTH-004, client vs server code | `references/nextjs-security.md` |
| VS-XSS-001, VS-SSRF-001, VS-REDIRECT-001 | `references/nextjs-security.md` |
| VS-STORAGE-002, VS-RLS-005, VS-AUTH-003 | `references/supabase-security.md` |
| Credits, stock, coupons, quotas: anything spent or redeemed | `references/race-conditions.md` |
| Deciding Confirmed / Likely / Unverified, severity, confidence | `references/finding-classification.md` |
| VS-PAY-*, VS-KEY-002, VS-RATE-001 | `references/nextjs-security.md` and the rule's remediation in the report |
| The second-opinion pass and the verdicts file | `references/verification.md` |
| Overall approach, scope, what not to do | `references/security-methodology.md` |

Load only what the current finding needs.

## Quick reference: rules

| Rule | Meaning |
|---|---|
| VS-RLS-001 | Table without Row Level Security |
| VS-RLS-002 | Policy does not restrict rows to their owner |
| VS-RLS-003 | Owner can write a privileged column (`is_admin`, `role`, `is_pro`) on their own row |
| VS-RLS-004 | Table is public on purpose; review its columns (improvement) |
| VS-RLS-005 | A later migration replaces an owner-scoped policy with a looser one |
| VS-AUTHZ-001 | Record fetched by a request ID with no ownership check (IDOR) |
| VS-AUTHZ-002 | Owner filter uses a user ID from the request |
| VS-AUTHZ-003 | Tenant ID from the request with no membership check |
| VS-AUTH-001 | Privileged entry point (including an Edge Function) with no authentication |
| VS-AUTH-002 | Server code trusts `getSession()` |
| VS-AUTH-003 | Role or plan read from `user_metadata`, which the user can edit |
| VS-AUTH-004 | Cron or webhook secret check skipped when the header or the secret is missing |
| VS-KEY-001 | Service-role key can reach the browser |
| VS-KEY-002 | Another provider's secret (OpenAI, Anthropic, Stripe, ...) can reach the browser |
| VS-PAY-001 | Payment webhook trusts events without checking the signature |
| VS-PAY-002 | Payment amount comes from the client |
| VS-RATE-001 | AI or email endpoint with no rate limit or quota |
| VS-STORAGE-001 | Storage policy not scoped to the object owner |
| VS-STORAGE-002 | Signed URL created with the service role for a path the caller chooses |
| VS-XSS-001 | User content rendered as raw HTML (`dangerouslySetInnerHTML`) |
| VS-SSRF-001 | Server fetches a URL the caller chooses |
| VS-REDIRECT-001 | Redirect target taken from the request (`?next=`) |
| VS-RPC-001 | SECURITY DEFINER function with no authorization check |
| VS-HARDEN-001 | Service-role module not marked `server-only` (improvement) |

## Common mistakes

- Promoting a scanner result to "Confirmed" without reading the code. Scanner findings start as "Unverified".
- Reporting a `using (true)` policy on a deliberately public table (a product catalogue) as a vulnerability. Check what the table holds.
- Treating a check in a client component or `middleware.ts` matcher as authorization for an API route. Only server-side checks on the same path count.
- Assuming an owner-scoped UPDATE policy is safe. RLS decides which rows a user may change, never which columns; check grants and triggers before you clear VS-RLS-003.
- Clearing VS-RPC-001 because a migration says `revoke execute ... from public`. Supabase grants EXECUTE to anon and authenticated directly; both must be revoked.
- Treating an Edge Function as private. With the default `verify_jwt`, the public anon key is a valid bearer token.
- Flagging `getSession()` in a Pages Router page or a client-side store. Code without `'use client'` is not necessarily server code.
- Rejecting a finding in the second opinion because it is "probably fine". A rejection names the control that blocks the attack and cites its line.
- Reporting VS-RATE-001 as Confirmed without checking for a platform limit (Vercel Firewall, an API gateway) the code cannot show. Ask, or leave it Likely.
- Clearing a credits or coupon endpoint because it checks the balance first. A check in TypeScript followed by a separate update is a race; see `references/race-conditions.md`.
- Clearing VS-REDIRECT-001 because the value starts with `/`. `//evil.example` and `/\evil.example` also start with `/`.
- Saying "no vulnerabilities found". Say what was checked and what was not.
