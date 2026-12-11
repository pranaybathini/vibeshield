# Supported checks

Run `python3 scripts/vibeshield.py rules` for the live list.

| Rule | Severity | Detects | Default classification |
|---|---|---|---|
| VS-RLS-001 | high | `create table` in the `public` schema with no `enable row level security` in any migration | Likely (the dashboard may have enabled it) |
| VS-RLS-002 | high | Policies whose `using`/`with check` does not tie rows to `auth.uid()`, a helper function that does, or a membership lookup | Likely |
| VS-AUTHZ-001 | high | Service-role query filtered by an ID from the request with no ownership or membership check on the path | Likely |
| VS-AUTHZ-002 | high | Owner filter (`user_id`, `owner_id`, ...) whose value comes from the request | Likely |
| VS-AUTHZ-003 | high | Tenant filter (`org_id`, `tenant_id`, ...) from the request with no membership lookup | Likely |
| VS-AUTH-001 | critical | Route handler, server action or `pages/api` handler that uses a service-role client and has no authentication on the path (client-side role checks are shown as evidence) | Likely |
| VS-AUTH-002 | medium | `auth.getSession()` used in server code (route, action, middleware, server component) | Likely |
| VS-KEY-001 | critical | Service-role key in a `NEXT_PUBLIC_` variable, a hard-coded service-role JWT or `sb_secret_` key, or a client component that reads the key or imports the admin client | Confirmed for public variables and literals, Likely otherwise |
| VS-STORAGE-001 | high | `storage.objects` policies scoped only by bucket, not by owner (select on public buckets is skipped) | Likely |
| VS-RPC-001 | high | `security definer` functions with no `auth.uid()`/role check and no `revoke execute` (triggers skipped) | Likely |
| VS-HARDEN-001 | low | Admin client module without `import 'server-only'` (improvement) | Confirmed |

## Recognised controls

The tracer treats these as protection on a path:

- `supabase.auth.getUser()` and `getClaims()` (verified identity).
- An owner filter whose value is the verified user's ID.
- A lookup in a table whose name contains `member`, filtered by the verified user.
- A role read from the database for the verified user and compared before the query.
- A comparison between a fetched row's owner column and the verified user.
- A webhook signature check (`constructEvent`, `verifySignature`, `verifyWebhook`, `timingSafeEqual`, or reading a `*signature` header) for routes without a session.

## Optional scanners

Used only when already installed and when `--scanners` allows them. Results are classified "Unverified" and deduplicated with each other and with built-in findings.

| Scanner | Command VibeShield runs | Network |
|---|---|---|
| Semgrep | `semgrep scan --config p/typescript --config p/javascript --json --metrics=off` | Downloads the rule packs from the Semgrep registry |
| Gitleaks | `gitleaks dir --redact --report-format json --exit-code 0` | None |
| Trivy | `trivy fs --scanners vuln,secret,misconfig --format json` | Downloads its vulnerability database |
| OSV-Scanner | `osv-scanner scan source --recursive --format json` | Queries the OSV API with package names and versions (not source code) |

Use `--scanners none` (the default) to avoid all network access.
