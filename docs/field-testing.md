# Field testing

Fixtures written by the author of the checks only show that the checks do what the author intended. To see how VibeShield behaves on code it was not written for, version 0.1.0 was run on 13 real Next.js + Supabase codebases before release:

- 3 private applications owned by the maintainer, one of them with Edge Functions and a `supabase db pull` schema.
- 10 open-source starters and examples: the Vercel subscription starter and the Next.js, Clerk, to-do, realtime, Slack-clone, user-management, caching and Edge Function examples from the Supabase repository.

Every finding was triaged by hand against the code. The analysis was static: no project code was run, and nothing was sent anywhere. This page gives aggregate numbers only. Findings in third-party projects are not published, and findings in the private applications were reported to their owner.

## Results

| | Before | After |
|---|---|---|
| Findings reported (vulnerabilities and improvements) | 73 | 25 |
| Clear false alarms | 56 | 1 |
| Real issues found | 10 | 13 |
| "Every signed-in user can read this table" (intent unknown) | 7 at high | 7 at medium, low confidence |

"Before" is the first complete build of the tool; "After" is this release. The three issues found only after the changes are a critical privilege escalation through an owner-writable `is_admin` column and two Edge Functions that use the service role without checking the caller.

The remaining false alarm is an Edge Function that is public by design: a form endpoint that only records a request and sends a confirmation email. A static tool cannot tell that from an unprotected endpoint, so the finding stays and the skill asks the agent to read the function before classifying it.

## What the false alarms were

| Cause | Share of false alarms | Fix |
|---|---|---|
| `supabase db pull` output quotes identifiers (`"auth"."uid"() = "user_id"`), so owner-scoped and deny-all (`using (false)`) policies looked unscoped | 57% | Identifiers are unquoted and `using (false)` is recognised before analysis |
| `server-only` reminders on Deno Edge Functions, which never reach a browser bundle | 23% | Files under `supabase/functions/` are skipped |
| `getSession()` in Pages Router pages and client-side stores, which have no `'use client'` but run in the browser | 7% | Only code that runs on the server is checked |
| Policies that are public on purpose ("Public profiles are viewable by everyone", published rows) | 5% | Reported as an improvement that lists the exposed columns |
| A trigger function whose `RETURNS "trigger"` was quoted, and a definer function that touches no table | 4% | Both are recognised and skipped |
| A policy for the internal `supabase_auth_admin` role, and the Supabase CLI's published local-development key | 4% | Recognised as safe |

## What was missed

- **Column-level privilege escalation (now VS-RLS-003).** A `profiles` table had `is_admin` and `is_pro` columns, an owner-scoped UPDATE policy, and Supabase's default table-wide UPDATE grant. Any user could make themselves admin from the browser console. RLS decides which rows a user may change, never which columns.
- **Edge Functions (now covered by VS-AUTH-001).** They were not treated as entry points. With `verify_jwt` on, the public anon key is a valid bearer token, so a cron-style function with no shared-secret check can be triggered by anyone.
- **`.match({ id })` filters.** The challenge fixture that tested this now passes.

Each of these shapes is reproduced with original code in the field suite (`evals/fixtures/f01`–`f06`), so a regression fails CI.
