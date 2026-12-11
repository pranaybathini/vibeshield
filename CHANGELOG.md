# Changelog

All notable changes to this project are documented here. The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and the project uses [Semantic Versioning](https://semver.org/).

## [Unreleased]

## [0.1.0] - 2026-12-11

### Added

- Agent skill (`SKILL.md`) with security playbooks for Supabase, Next.js, authorization analysis and finding classification.
- Triage tool `scripts/vibeshield.py` with `audit`, `inventory`, `rules` and `scanners` commands, Markdown and JSON reports.
- Thirteen rules for Next.js + Supabase: missing RLS, permissive policies, owner-writable privilege columns, intentionally public tables, IDOR, client-supplied user IDs, cross-tenant access, unauthenticated privileged entry points (including Supabase Edge Functions), `getSession()` on the server, service-role key exposure, storage policies, unguarded `SECURITY DEFINER` functions, and missing `server-only`.
- Parsing of `supabase db pull` output: quoted identifiers, table, column and function grants, triggers and `ALTER TABLE` foreign keys.
- Cross-file tracing from route handlers, server actions, `pages/api` handlers and server components.
- Optional Semgrep, Gitleaks, Trivy and OSV-Scanner adapters with deduplication.
- Evaluation suite with 20 core, 5 challenge and 6 field fixtures, and committed results.
- Field-testing notes on 13 real Next.js + Supabase projects (aggregate numbers only).

[Unreleased]: https://github.com/pranaybathini/vibeshield/compare/v0.1.0...HEAD
[0.1.0]: https://github.com/pranaybathini/vibeshield/releases/tag/v0.1.0
