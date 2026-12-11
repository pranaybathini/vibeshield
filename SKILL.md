---
name: vibeshield
description: Use when asked to audit, security-review or pentest-review a Next.js application that uses Supabase, or when checking AI-generated code for broken access control, missing Row Level Security, IDOR, cross-tenant access, client-supplied user IDs, a leaked service-role key, open storage buckets or unguarded SECURITY DEFINER functions.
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

1. **Map the project.** Run `python3 <skill-dir>/scripts/vibeshield.py inventory <target>`. Note the entry points (route handlers, server actions, `pages/api`, middleware), which modules create a service-role client, and which tables have RLS and policies.
2. **Run the triage.** Run `python3 <skill-dir>/scripts/vibeshield.py audit <target> --format both --output <target>/.vibeshield --scanners auto`. `auto` uses only scanners that are already installed; use `--scanners none` if the user does not want them run.
3. **Validate each candidate.** Open every file and line in the finding's evidence. Follow the call path the finding lists and look for what the script cannot see: an ownership check in a different shape, a guard in middleware, a policy defined in the dashboard instead of migrations. Load the reference that matches the rule (table below). Reclassify with `references/finding-classification.md`.
4. **Look for what triage misses.** Walk every entry point from the inventory that has no finding and check it against `references/authorization-analysis.md`. Pay attention to `.match()`, `.or()`, raw `.rpc()` calls, role columns the owner can update, and helpers the script did not resolve.
5. **Write the report** with `references/report-template.md`. Keep the five sections even when a section is empty.

## Which reference to load

| Finding or question | Load |
|---|---|
| VS-RLS-*, VS-STORAGE-001, VS-RPC-001, policies in general | `references/supabase-security.md` |
| VS-AUTHZ-*, VS-AUTH-001, anything about "who may access this row" | `references/authorization-analysis.md` |
| VS-KEY-001, VS-HARDEN-001, VS-AUTH-002, client vs server code | `references/nextjs-security.md` |
| Deciding Confirmed / Likely / Unverified, severity, confidence | `references/finding-classification.md` |
| Overall approach, scope, what not to do | `references/security-methodology.md` |

Load only what the current finding needs.

## Quick reference: rules

| Rule | Meaning |
|---|---|
| VS-RLS-001 | Table without Row Level Security |
| VS-RLS-002 | Policy does not restrict rows to their owner |
| VS-AUTHZ-001 | Record fetched by a request ID with no ownership check (IDOR) |
| VS-AUTHZ-002 | Owner filter uses a user ID from the request |
| VS-AUTHZ-003 | Tenant ID from the request with no membership check |
| VS-AUTH-001 | Privileged entry point with no authentication |
| VS-AUTH-002 | Server code trusts `getSession()` |
| VS-KEY-001 | Service-role key can reach the browser |
| VS-STORAGE-001 | Storage policy not scoped to the object owner |
| VS-RPC-001 | SECURITY DEFINER function with no authorization check |
| VS-HARDEN-001 | Service-role module not marked `server-only` (improvement) |

## Common mistakes

- Promoting a scanner result to "Confirmed" without reading the code. Scanner findings start as "Unverified".
- Reporting a `using (true)` policy on a deliberately public table (a product catalogue) as a vulnerability. Check what the table holds.
- Treating a check in a client component or `middleware.ts` matcher as authorization for an API route. Only server-side checks on the same path count.
- Saying "no vulnerabilities found". Say what was checked and what was not.
