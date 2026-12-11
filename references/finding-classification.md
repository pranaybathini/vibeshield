# Finding classification

## Kind

- **Vulnerability:** an attacker can read or change data, or act as someone else, that they should not.
- **Improvement:** defence in depth or hygiene with no direct exploit (VS-HARDEN-001, missing `search_path`, `select auth.uid()` wrapper).

## Classification

| Class | Meaning | Who can assign it |
|---|---|---|
| **Confirmed** | The vulnerable path was traced end to end. You can quote every line involved and describe the exact request that exploits it. No control on the path stops it. | The script, only for unambiguous facts (a service-role key in a `NEXT_PUBLIC_` variable or a source literal). The agent, after tracing. |
| **Likely** | The pattern matches and no control was found, but part of the path was inferred (an unresolved import, a helper outside the repo, policies that may exist only in the dashboard). | Script or agent. |
| **Unverified** | Reported by an external scanner or a heuristic and not yet traced. | Default for scanner output. |

Downgrade or drop a finding when you find a control the script missed. Say what the control is in the report.

## Severity

| Severity | Typical cases |
|---|---|
| critical | Service-role key exposed; unauthenticated access to privileged writes or to all users' data. |
| high | Any signed-in user can read or change other users' or tenants' data (IDOR, missing RLS on user data, open storage, unguarded definer function). |
| medium | Exploit needs an extra condition (forged cookie accepted only on some paths, data of limited sensitivity). |
| low | Hardening gaps without a direct exploit. |

Raise severity for sensitive data (payments, health, credentials) and lower it when the exposed data is already public. Explain any change from the rule's default.

## Confidence

How sure the classification is: **high** (every step quoted), **medium** (one inferred step), **low** (pattern only). Confirmed findings should have high confidence.

## Required fields

Every finding in the final report has: ID, title, severity, confidence, classification, file and line, evidence, root cause, attack scenario, preconditions, impact, remediation, verification test, and CWE/OWASP references.
