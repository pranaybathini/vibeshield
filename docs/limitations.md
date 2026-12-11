# Limitations

VibeShield is a triage tool. Read this before relying on a clean result.

## What the analysis cannot see

- **No full parser.** TypeScript is analysed at the text level. Code shapes that are not followed include `.match({...})`, `.or()` and string `.filter()` expressions, query builders stored in variables, values passed through spreads or deeply nested objects, dynamic imports, barrel re-exports, and calls more than four levels deep. The challenge fixture `c02-match-filter-idor` is a known miss for this reason.
- **Only supabase-js.** Queries through Prisma, Drizzle, `postgres` or raw SQL from the app are not analysed.
- **Migrations, not the database.** Policies, grants and buckets created in the Supabase dashboard are invisible. A missing migration can produce a false positive (RLS looks off) or a false negative (a loose policy added by hand).
- **Simple SQL parsing.** Unusual DDL (policies created in `DO` blocks, dynamic SQL, `ALTER POLICY`) may be missed.
- **Heuristic names.** Owner and tenant columns are recognised by name (`user_id`, `owner_id`, `org_id`, ...) or by a reference to `auth.users`. Other names are not.
- **No runtime.** Nothing is executed, so behaviour that depends on environment variables, feature flags or deployed configuration is out of reach.

## Coverage

- Next.js and Supabase only. Other frameworks and backends are not supported.
- Authorization-focused. XSS, SSRF, injection, CSRF, rate limiting, headers and business logic are not checked by the built-in rules (Semgrep, if installed, covers some of these).

## Evaluation

- The core fixtures were written by the same author as the checks. Perfect scores there show the checks behave as designed; they do not estimate real-world detection rates.
- The challenge suite is small (5 fixtures). Its one known miss is kept on purpose.
- The agent workflow in `SKILL.md` has not yet been measured with repeated agent runs; only the deterministic tool is covered by the evaluation.

## Agent compatibility

The skill format follows Claude Code's agent skills. It has not been tested with Codex, Cursor or other agents. The Python tool works on its own from any shell.
