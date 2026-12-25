# Usage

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

