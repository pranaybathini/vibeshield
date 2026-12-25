# VibeShield

**A security audit skill for AI-built Next.js + Supabase apps.**

[![CI](https://github.com/pranaybathini/vibeshield/actions/workflows/ci.yml/badge.svg)](https://github.com/pranaybathini/vibeshield/actions/workflows/ci.yml)
[![License: Apache-2.0](https://img.shields.io/badge/License-Apache_2.0-blue.svg)](LICENSE)
[![Python 3.10+](https://img.shields.io/badge/python-3.10%2B-blue.svg)](pyproject.toml)
[![Agent Skill](https://img.shields.io/badge/agent-skill-6f42c1.svg)](SKILL.md)

Coding agents build working Next.js + Supabase apps in minutes. They also leave tables without Row Level Security, fetch records by an ID from the URL with the service-role key, and trust a `userId` from the request body. Those bugs pass every test, because the tests come from the same agent.

VibeShield gives your agent a checklist for exactly these mistakes and a small, dependency-free Python scanner that points it at the right file and line. The agent then confirms or rejects each finding by reading the code, and writes a report you can act on.

## Install

**Claude Code plugin**

```text
/plugin marketplace add pranaybathini/vibeshield
/plugin install vibeshield@vibeshield
```

**Codex, Cursor and other agents** with the [skills CLI](https://github.com/vercel-labs/skills)

```sh
npx skills add pranaybathini/vibeshield -a claude-code   # or -a codex, -a cursor
```

**Scanner only**

```sh
pip install git+https://github.com/pranaybathini/vibeshield
```

Python 3.10 or later, no other dependencies. More options in [docs/install.md](docs/install.md).

## Use

Ask your agent:

> Audit this app for security issues with VibeShield.

It maps the project, runs the scanner, checks every finding against the code, gets a second opinion, and writes the report. Or run the scanner yourself:

```sh
vibeshield audit path/to/app                    # Markdown report
vibeshield audit path/to/app --fail-on high     # exit 2 on high or critical findings
vibeshield fix path/to/app --output fixes.sql   # SQL migration for database findings
```

All commands, the GitHub Action and a sample report: [docs/usage.md](docs/usage.md).

## What it catches

- **Database:** tables without RLS, policies that don't limit rows to their owner, users who can set `is_admin` or `role` on their own row, policies loosened by a later migration, storage open to every user, unguarded `SECURITY DEFINER` functions.
- **Access control:** IDOR through the service-role key, user and tenant IDs taken from the request, unauthenticated admin routes and Edge Functions, `getSession()` trusted on the server, roles read from `user_metadata`.
- **Secrets:** the service-role key or an OpenAI, Anthropic or Stripe secret reaching the browser.
- **Payments and abuse:** unsigned payment webhooks, prices sent by the browser, AI and email endpoints with no rate limit, cron secrets that pass when missing.
- **Web:** stored XSS through `dangerouslySetInnerHTML`, SSRF, open redirects, signed URLs for any file path.
- **Races:** credits, coupons and stock spent twice, checked by the agent rather than a rule.

24 rules in all, listed in [docs/supported-checks.md](docs/supported-checks.md). If Semgrep, Gitleaks, Trivy or OSV-Scanner are already installed, their results are merged in.

## How it works

- **Scanner.** Parses SQL migrations and `supabase db pull` dumps, classifies routes, server actions, Edge Functions and client code, traces each entry point across imports, and writes Markdown, JSON or SARIF.
- **Review.** The skill tells the agent how to confirm each finding and what the scanner can't see, from ownership checks in odd shapes to races.
- **Second opinion.** A fresh reviewer tries to disprove every finding. Its verdicts must cite real `file:line` references, which the tool checks, and rejected findings stay in the report.
- **Fixes.** `vibeshield fix` writes a SQL migration for database findings, then re-runs the audit with it applied to a copy of the project.
- **CI gate.** A GitHub Action uploads SARIF to code scanning and fails a pull request only on findings that are new since your baseline ([docs/ci.md](docs/ci.md)).

VibeShield only reads files. It never runs your code, installs anything or sends your source anywhere ([threat model](docs/threat-model.md)).

## How well it works

- **Fixtures:** 57 small apps, vulnerable and safe; every expected finding is caught with no false positives ([results](evals/results/results.md)). These were written alongside the rules, so they catch regressions rather than measure detection. A [SARIF benchmark](benchmark/) scores any tool on three more apps.
- **Real code:** on 13 real Next.js + Supabase codebases, false alarms fell from 56 to 1 during development, and 13 real issues turned up, including a critical privilege escalation ([field testing](docs/field-testing.md)).
- **Held-out apps:** on two tests of unfamiliar code with 36 planted bugs each, Claude with VibeShield found 34 and 36, against 33 and 35 without it. The scanner alone found 19 and 10, with 14 false positives each time, so treat it as a starting point for the review ([details](docs/held-out-tests.md)).

## Limitations

- Next.js + Supabase only.
- Reads migrations, not the live database, so policies made in the dashboard are invisible.
- Text-level analysis, not a full TypeScript parser, so some code shapes are missed.
- A clean report does not mean the app is secure.

More in [docs/limitations.md](docs/limitations.md). Planned work is in [docs/roadmap.md](docs/roadmap.md).

## Contributing

Fixtures that VibeShield gets wrong are the most useful contribution. See [CONTRIBUTING.md](CONTRIBUTING.md). To report a vulnerability in VibeShield itself, see [SECURITY.md](SECURITY.md).

## License

[Apache License 2.0](LICENSE)
