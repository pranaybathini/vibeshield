# Limitations

VibeShield is a triage tool. Read this before relying on a clean result.

## What the analysis cannot see

- **No full parser.** TypeScript is analysed at the text level. Code shapes that are not followed include `.or()` and string `.filter()` expressions, query builders stored in variables, values passed through spreads or deeply nested objects, dynamic imports, barrel re-exports, and calls more than four levels deep.
- **Only supabase-js.** Queries through Prisma, Drizzle, `postgres` or raw SQL from the app are not analysed.
- **Migrations, not the database.** Policies, grants and buckets created in the Supabase dashboard are invisible. A missing migration can produce a false positive (RLS looks off) or a false negative (a loose policy added by hand).
- **Simple SQL parsing.** Unusual DDL (policies created in `DO` blocks, dynamic SQL, `ALTER POLICY`) may be missed. `DROP POLICY` and a later `REVOKE` are understood, so a migration that replaces a policy or closes a grant clears the finding.
- **Heuristic names.** Owner and tenant columns are recognised by name (`user_id`, `owner_id`, `org_id`, ...) or by a reference to `auth.users`. Privileged columns for VS-RLS-003 are recognised by name too, so a column called `flags` or `tier_code` is missed.
- **Trigger guards are taken on trust.** A BEFORE trigger that mentions `new.is_admin` counts as protecting it; the tool does not check that the trigger actually rejects the change.
- **Edge Function settings.** `verify_jwt` in `supabase/config.toml` is not read, and shared-secret comparisons are accepted even when they are not constant-time. A function that verifies the caller with something other than `getUser()`, `getClaims()` or a shared secret is reported.
- **Statements are split by brackets and line breaks.** Code with or without semicolons is handled, but an unusual line break (a statement that continues on a line starting with `(` or a template literal) can end a statement early.
- **Payment, key and rate-limit rules are pattern based.** VS-RATE-001 accepts any limiter word in the path or in any middleware file, whatever the matcher covers, and a `credit` or `quota` check counts as a limit. VS-PAY-001 accepts any `.verify(` call as a signature check. VS-PAY-002 only knows Stripe's API. Platform limits (Vercel Firewall, API gateways) are invisible.
- **Fixes are generated from the migrations.** `vibeshield fix` only covers database rules, guesses owner columns by name, and can set `search_path = ''` on a function whose body uses unqualified names. Review every block, and test on a branch database before applying.
- **No runtime.** Nothing is executed, so behaviour that depends on environment variables, feature flags or deployed configuration is out of reach.

## Coverage

- Next.js and Supabase only. Other frameworks and backends are not supported.
- Authorization-focused. XSS, SSRF and open redirects are covered only in the common Next.js shapes (`dangerouslySetInnerHTML`, `fetch(url)`, `redirect(next)`). Injection, CSRF, headers and general business logic are not checked by the built-in rules (Semgrep, if installed, covers some of these).
- No rule for race conditions. Double-spending credits, coupons or stock needs the second statement read in context; the skill walks through it in `references/race-conditions.md`.

## Evaluation

- The core fixtures were written by the same author as the checks. Perfect scores there show the checks behave as designed; they do not estimate real-world detection rates.
- The benchmark apps in `benchmark/` were written by the same author too, and stopped being a held-out set once a fix was made by studying their misses (see `benchmark/README.md`).
- On two held-out tests of about 10,000 lines each, the triage tool alone found 19 and 10 of 36 planted vulnerabilities with 14 false positives each. Treat its output as candidates for the skill's review, not as results. See [held-out-tests.md](held-out-tests.md).
- The challenge suite is small (5 fixtures) and the field suite (6 fixtures) reproduces shapes seen in real projects with original code. Both are far from a benchmark.
- See [field-testing.md](field-testing.md) for how the tool did on real code before and after the fixes in this version.
- The agent workflow in `SKILL.md` has been measured with one run per reviewer on the held-out tests, not with repeated runs, so the difference between reviewers there may be noise. Only the deterministic tool is covered by the automated evaluation.

## Agent compatibility

The skill format follows the agent skills standard. It is installable in Claude Code as a plugin and in Codex, Cursor and other agents through the skills CLI, but it has been exercised mostly in Claude Code. The Python tool works on its own from any shell.
