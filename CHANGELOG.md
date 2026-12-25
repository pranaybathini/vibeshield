# Changelog

All notable changes to this project are documented here. The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and the project uses [Semantic Versioning](https://semver.org/).

## [Unreleased]

### Added

- [Held-out tests](docs/held-out-tests.md): results of the triage tool and of agent reviews on two tests of code the checks were not built for, including the misses and false positives, linked from the README, the benchmark notes and the limitations page.

### Changed

- Shorter README in the layout of other agent skills: install, use, what it catches, how it works, how well it works. The full command list and sample report moved to [docs/usage.md](docs/usage.md), and the roadmap to [docs/roadmap.md](docs/roadmap.md).

## [0.1.0] - 2026-12-11

### Added

- Agent skill (`SKILL.md`) with security playbooks for Supabase, Next.js, authorization analysis and finding classification.
- Triage tool `scripts/vibeshield.py` with `audit`, `inventory`, `rules` and `scanners` commands, Markdown and JSON reports.
- Thirteen rules for Next.js + Supabase: missing RLS, permissive policies, owner-writable privilege columns, intentionally public tables, IDOR, client-supplied user IDs, cross-tenant access, unauthenticated privileged entry points (including Supabase Edge Functions), `getSession()` on the server, service-role key exposure, storage policies, unguarded `SECURITY DEFINER` functions, and missing `server-only`.
- Parsing of `supabase db pull` output: quoted identifiers, table, column and function grants, triggers and `ALTER TABLE` foreign keys.
- Cross-file tracing from route handlers, server actions, `pages/api` handlers and server components.
- Optional Semgrep, Gitleaks, Trivy and OSV-Scanner adapters with deduplication.
- Evaluation suite with 46 core, 5 challenge and 6 field fixtures, and committed results.
- Field-testing notes on 13 real Next.js + Supabase projects (aggregate numbers only).
- Rules for the rest of the usual vibe-coded stack: VS-PAY-001 (payment webhook without signature verification), VS-PAY-002 (payment amount from the client), VS-KEY-002 (provider secrets such as OpenAI, Anthropic or Stripe keys in the browser) and VS-RATE-001 (AI and email endpoints without a rate limit).
- SARIF 2.1.0 output for GitHub code scanning, with rule metadata, `security-severity` and stable fingerprints that survive line shifts.
- Baselines (`vibeshield baseline`, `audit --baseline`) so `--fail-on` blocks only new findings.
- Second-opinion verdicts (`audit --verdicts`, `references/verification.md`): confirm, send for validation or reject each finding with a reason and a `file:line` trace that the tool checks against the files.
- `vibeshield fix`: a ready-made SQL migration for RLS, policy, column-grant, `SECURITY DEFINER` and storage findings, verified by re-running the audit on a copy of the project.
- A composite GitHub Action (`action.yml`) and [CI guide](docs/ci.md).
- Claude Code plugin and marketplace manifests, and install steps for the skills CLI (Codex, Cursor and others) in [docs/install.md](docs/install.md).
- A benchmark of three original apps with 18 planted vulnerabilities and 14 safe lookalikes, and a SARIF scorer that works for any tool.
- Seven rules for gaps found on a larger held-out test: VS-RLS-005 (a later migration loosens an owner-scoped policy), VS-AUTH-003 (roles in `user_metadata`), VS-AUTH-004 (secret check skipped when the header or secret is missing), VS-STORAGE-002 (signed URL for a caller-chosen path), VS-XSS-001, VS-SSRF-001 and VS-REDIRECT-001, each with a vulnerable and a secure fixture.
- A race-condition step in the skill's review and `references/race-conditions.md`, for double-spending credits, coupons and stock.

### Fixed

- Statements in code written without semicolons are now split correctly. Before, an assignment swallowed the rest of the function, so IDOR, client-supplied user ID and client price findings were missed in Prettier `semi: false` projects.
- `--fail-on` accepts `none` as well as `never`.
- VS-KEY-001 now matches only Supabase keys, so a public Stripe secret is reported as VS-KEY-002 instead of as a service-role leak.
- A secret compared inside a template literal (`` `Bearer ${process.env.CRON_SECRET}` ``) is now recognised as a guard, so correctly protected cron routes no longer get VS-AUTH-001 or VS-RATE-001.

[Unreleased]: https://github.com/pranaybathini/vibeshield/compare/v0.1.0...HEAD
[0.1.0]: https://github.com/pranaybathini/vibeshield/releases/tag/v0.1.0
