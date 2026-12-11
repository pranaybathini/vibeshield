# Report template

Use this layout for the final report. Keep all five sections, even when empty.

```markdown
# Security audit: <project name>

<date> · VibeShield <version> · <who validated: agent / person>

> Static review of the repository at <commit or date>. Nothing was executed. No findings in a section does not mean the application is secure.

## Summary

- Stack: <framework, Supabase packages, migrations present?>
- Scope: <entry points, tables, functions reviewed>
- Results: <n> verified, <n> potential, <n> improvements
- Scanners run: <list, or none and why>

## Verified vulnerabilities

### <ID> · <title>

| Rule | Severity | Confidence | Classification |
|---|---|---|---|
| <rule> | <severity> | <confidence> | Confirmed |

**Location:** `<file>:<line>`

**Evidence:** <quoted lines and the call path>

**Root cause:** <one or two sentences>

**Attack scenario:** <the exact request an attacker sends>

**Preconditions:** <what the attacker needs>

**Impact:** <what they get>

**Remediation:** <the specific change, with code>

**Verification test:** <how to prove the fix works>

**References:** <CWE, OWASP>

## Potential vulnerabilities

<same layout, classification Likely or Unverified, plus what would confirm or rule it out>

## Security improvements

<hardening items, one short block each>

## Checks that were not possible

<scanners not installed, files that could not be parsed, dashboard-only configuration, anything you could not trace>

## Areas not covered

<business logic, runtime behaviour, infrastructure, rate limiting, headers, third-party services, and any part of the repository you did not review>
```
