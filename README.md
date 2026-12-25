# VibeShield

**The security auditor for AI-built software. Find the vulnerabilities your coding agent missed.**

[![CI](https://github.com/pranaybathini/vibeshield/actions/workflows/ci.yml/badge.svg)](https://github.com/pranaybathini/vibeshield/actions/workflows/ci.yml)
[![License: Apache-2.0](https://img.shields.io/badge/License-Apache_2.0-blue.svg)](LICENSE)

Coding agents build working Next.js + Supabase apps in minutes. They also leave tables without Row Level Security, fetch records by an ID from the URL with the service-role key, and trust a `userId` from the request body. Those bugs pass every test, because the tests are written by the same agent.

VibeShield is an agent skill plus a small, dependency-free Python tool that looks for exactly these authorization mistakes. The tool does deterministic triage and points at file and line; the skill tells your agent how to trace each candidate, decide whether it is real, and write a report a person can act on.

## What it checks

Version 0.1.0 covers **Next.js (App Router and Pages Router) with Supabase**:

| Rule | What it finds |
|---|---|
| VS-RLS-001 | Tables without Row Level Security |
| VS-RLS-002 | Policies that do not restrict rows to their owner (`using (true)`, `auth.uid() is not null`) |
| VS-RLS-003 | Privilege escalation: the row owner can set `is_admin`, `role` or `is_pro` on their own profile, because RLS filters rows, not columns |
| VS-RLS-004 | Tables that are public on purpose, with every column they expose listed for review (improvement) |
| VS-AUTHZ-001 | IDOR: a record fetched by a request ID with the service-role key and no ownership check, followed across files |
| VS-AUTHZ-002 | Owner filters that trust a user ID sent by the client |
| VS-AUTHZ-003 | Cross-tenant access: an `org_id` from the request with no membership check |
| VS-AUTH-001 | Privileged route handlers, server actions and Supabase Edge Functions with no authentication, including "admin-only" endpoints protected only in the UI |
| VS-AUTH-002 | Server code trusting `getSession()` instead of `getUser()`/`getClaims()` |
| VS-KEY-001 | The service-role key in a `NEXT_PUBLIC_` variable, a client component, or a hard-coded literal |
| VS-KEY-002 | An OpenAI, Anthropic, Stripe or other provider secret that reaches the browser (`NEXT_PUBLIC_OPENAI_API_KEY`, `dangerouslyAllowBrowser`) |
| VS-PAY-001 | A payment webhook that acts on events without verifying the provider's signature |
| VS-PAY-002 | A checkout or payment intent whose amount comes from the browser |
| VS-RATE-001 | An AI or email endpoint with no rate limit or quota, so anyone can run up the bill |
| VS-STORAGE-001 | Storage policies scoped to a bucket but not to the file's owner |
| VS-RPC-001 | `SECURITY DEFINER` functions that anon or authenticated can still execute, with no authorization check |
| VS-HARDEN-001 | Admin client modules not marked `server-only` (improvement) |
| VS-RLS-005 | A later migration that loosens or replaces an owner-scoped policy |
| VS-AUTH-003 | Roles, admin flags or plans read from `user_metadata`, which every user can edit |
| VS-AUTH-004 | Cron and webhook secret checks that pass when the header or the secret is missing |
| VS-STORAGE-002 | Signed URLs created with the service role for a file path the caller chooses |
| VS-XSS-001 | User content rendered with `dangerouslySetInnerHTML` and no sanitizer |
| VS-SSRF-001 | Server-side fetches of a URL the caller chooses |
| VS-REDIRECT-001 | Open redirects through `?next=` and similar parameters |

Optional adapters run **Semgrep, Gitleaks, Trivy and OSV-Scanner** if they are already installed, and merge duplicate results. See [docs/supported-checks.md](docs/supported-checks.md).

## How it works

```
your agent ──reads──► SKILL.md + references/       (how to audit, validate and report)
     │
     └──runs──► scripts/vibeshield.py audit <app>
                  ├─ parse SQL migrations and `db pull` dumps: tables, RLS, policies,
                  │  grants, triggers, functions, buckets
                  ├─ classify files: routes, server actions, Edge Functions, client code, middleware
                  ├─ trace from every entry point across imports (4 levels)
                  ├─ apply the VS-* rules, run installed scanners, deduplicate
                  └─ write Markdown, JSON and SARIF reports
```

Three things sit on top of the triage:

- **A second opinion.** A fresh reviewer, a subagent when the agent has one, tries to disprove every finding and writes a verdicts file. Each verdict must cite real `file:line` references, which the tool checks, and rejected findings stay visible in the report. See [references/verification.md](references/verification.md).
- **Ready-made fixes.** `vibeshield fix` writes a SQL migration for the database findings (RLS, policies, column grants, `SECURITY DEFINER` functions, storage), then re-runs the audit on a copy of the project with the migration added and reports what it closed and whether it opened anything new.
- **A CI gate.** A GitHub Action uploads SARIF to code scanning and fails pull requests only on findings that are new since the committed baseline. See [docs/ci.md](docs/ci.md).

It only reads files. It never runs your code, installs anything, or sends your source anywhere. Details in [docs/architecture.md](docs/architecture.md) and [docs/threat-model.md](docs/threat-model.md).

## Install

Requires Python 3.10 or later. No other dependencies.

**Claude Code plugin:**

```text
/plugin marketplace add pranaybathini/vibeshield
/plugin install vibeshield@vibeshield
```

**Claude Code, Codex, Cursor and other agents** with the [skills CLI](https://github.com/vercel-labs/skills):

```sh
npx skills add pranaybathini/vibeshield -a claude-code   # or -a codex, -a cursor; add -g for every project
```

**Command-line tool only:**

```sh
pip install git+https://github.com/pranaybathini/vibeshield
vibeshield --version
```

Manual installs and details: [docs/install.md](docs/install.md). The skill has been used most with Claude Code; the other agents load the same `SKILL.md` but have had less testing.

## Usage

In Claude Code, ask:

> Audit this app for security issues with VibeShield.

The agent follows `SKILL.md`: it maps the project, runs the triage, validates each finding against the code, and writes the report.

From a shell:

```sh
python3 scripts/vibeshield.py inventory path/to/app        # JSON map of routes, clients, tables, policies
python3 scripts/vibeshield.py audit path/to/app            # Markdown report on stdout
python3 scripts/vibeshield.py audit path/to/app --format all --output .vibeshield   # Markdown, JSON and SARIF
python3 scripts/vibeshield.py audit path/to/app --scanners auto --fail-on high   # exit 2 on high or critical
python3 scripts/vibeshield.py baseline path/to/app -o .vibeshield/baseline.json  # accept today's findings
python3 scripts/vibeshield.py audit path/to/app --baseline .vibeshield/baseline.json --fail-on high  # fail on new ones only
python3 scripts/vibeshield.py audit path/to/app --verdicts verdicts.json          # apply a reviewed second opinion
python3 scripts/vibeshield.py fix path/to/app --output supabase/migrations/20261211000000_vibeshield_fixes.sql
python3 scripts/vibeshield.py scanners                     # which optional scanners are installed
```

In GitHub Actions:

```yaml
- uses: pranaybathini/vibeshield@v0.1.0
  with:
    fail-on: high
    baseline: .vibeshield/baseline.json
```

## Sample report

Output for the `v03-idor-cross-file` evaluation fixture, shortened:

```markdown
### VS-0001 · Object fetched by a client-supplied ID without an ownership check (IDOR)

| Rule | Severity | Confidence | Classification | Source |
|---|---|---|---|---|
| VS-AUTHZ-001 | high | high | Likely | vibeshield |

**Location:** `app/api/bookings/[id]/route.ts:5` (entry point GET), `lib/bookings.ts:6` (query)

**Evidence**

- Call path: app/api/bookings/[id]/route.ts:5 `GET()` → lib/bookings.ts:4 `getBooking()`.
- lib/bookings.ts:6 queries `bookings` with a service-role client (`supabase`), filtered by `id` = `bookingId`, a value from the request.
- The caller is authenticated (app/api/bookings/[id]/route.ts:9), but no comparison between the record and the caller was found on the path.

**Attack scenario:** A signed-in attacker changes the ID in the URL or request body to another user's record ID and receives or modifies that record.

**Remediation:** Filter by the caller as well as the ID (`.eq('id', id).eq('user_id', user.id)`), or switch to the user-scoped client so RLS policies apply.

**Verification test:** Create records as user A, request one as user B with A's ID, and confirm a 403 or 404.

**References:** CWE-639, OWASP API Security Top 10 API1:2023, OWASP Top 10 A01:2021
```

Every report has five sections: verified vulnerabilities, potential vulnerabilities, security improvements, checks that were not possible, and areas not covered. **No findings does not mean the application is secure.**

## Evaluation

The [evaluation suite](evals/) has three parts: 46 core fixtures (23 vulnerable apps and 23 secure apps with risky-looking but safe patterns), 5 challenge fixtures written after the checks were frozen, and 6 field fixtures that reproduce, in original code, shapes found while testing on real projects. Current results from `python3 evals/run_eval.py`:

| Suite | TP | FP | FN | Precision | Recall |
|---|---|---|---|---|---|
| Core (46 fixtures) | 32 | 0 | 0 | 1.000 | 1.000 |
| Challenge (5 fixtures) | 4 | 0 | 0 | 1.000 | 1.000 |
| Field (6 fixtures) | 2 | 0 | 0 | 1.000 | 1.000 |

Fixture scores show the checks behave as designed and catch regressions; they are not a detection rate. For behaviour on real code, see [docs/field-testing.md](docs/field-testing.md): on 13 real Next.js + Supabase codebases, this release cut clear false alarms from 56 to 1 and found three real issues the first build missed, one of them critical. Full fixture results: [evals/results/results.md](evals/results/results.md).

### Benchmark

[`benchmark/`](benchmark/) holds three small original apps (an invoicing SaaS, a community board and an AI writing tool) with 18 planted vulnerabilities and 14 safe lookalikes, and a scorer that reads SARIF from any tool. VibeShield finds 18 of 18 with no false positives ([results](benchmark/RESULTS.md)). Read the [history](benchmark/README.md#history) before quoting that: the same author wrote the apps and the tool, and the last fix was found by studying the benchmark's misses. Other tools can be scored by dropping their SARIF into a folder and running `python3 benchmark/score.py --dir FOLDER`. On a blind copy, a Supabase RLS checker found 2 of 18, and Claude found 17 of 18 with VibeShield, with another security skill and with no skill at all, so this benchmark is too small to tell agent reviews apart.

### Held-out tests

Two larger tests on code the checks were not built for, each with 36 planted vulnerabilities and 24 safe lookalikes, give a less flattering picture ([details](docs/held-out-tests.md)):

| | Test A | Test B (fresh) |
|---|---|---|
| Triage tool alone | 19 of 36, 14 false positives | 10 of 36, 14 false positives |
| Claude with no skill | 33 of 36, 3 false positives | 35 of 36, 0 false positives |
| Claude with VibeShield | 34 of 36, 0 false positives | 36 of 36, 0 false positives |

The triage tool is a starting point for the review, not the review. A strong model already finds most of these bugs; in one run per reviewer, the skill added one bug per test (a race in Test B) and removed false positives. What VibeShield mainly adds is a repeatable process: the same checks every time, a CI gate on new findings, a second opinion whose citations are checked, and verified SQL fixes.

## Limitations

- Text-level analysis, not a full TypeScript parser: some code shapes are not followed.
- Reads SQL migrations, not the live database; dashboard-only policies are invisible.
- Mostly authorization, secrets, payments and abuse. XSS, SSRF and open redirects only in their common Next.js shapes; no injection or general business-logic checks. Race conditions (double-spending credits or coupons) are left to the skill's review step, not a rule.
- Next.js + Supabase only.
- On unfamiliar code the triage tool alone misses most bugs and raises false alarms; see [held-out tests](docs/held-out-tests.md).

Read [docs/limitations.md](docs/limitations.md) before relying on a clean result.

## Roadmap

- More code shapes in the tracer (`.or()`, query builders in variables), driven by new failing fixtures.
- A rule for check-then-act races on credits, coupons and stock, once it can be made precise enough.
- Read `supabase/config.toml` (`verify_jwt`, exposed schemas) and SQL views.
- Fixtures based on real, already-public and fixed vulnerabilities, with permission.
- More runs of the full agent workflow on held-out apps, including apps written by people, so the skill's lift can be measured with more than one run.
- Fewer false alarms on unfamiliar code: point VS-AUTH-001 and VS-AUTHZ-001 at the vulnerable line instead of the function, and skip `getSession()` calls whose result does not decide access.
- More stacks: Prisma/Drizzle on Postgres, Firebase.
- An optional MCP server that wraps the same audit API.

## Contributing

Bug reports, new fixtures (especially ones VibeShield gets wrong) and new checks are welcome. See [CONTRIBUTING.md](CONTRIBUTING.md). To report a vulnerability in VibeShield itself, see [SECURITY.md](SECURITY.md).

## License

[Apache License 2.0](LICENSE).
