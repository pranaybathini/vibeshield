# Threat model

Two threat models matter: the applications VibeShield audits, and VibeShield itself.

## Applications under audit

**Assets:** user rows in Supabase tables, files in Storage, the service-role key, privileged database functions.

**Attackers considered:**

| Attacker | Capabilities |
|---|---|
| Anonymous visitor | Reads the client bundle (and so the anon key and every `NEXT_PUBLIC_` value), calls any route handler, server action or Supabase REST endpoint. |
| Signed-in user | All of the above with a valid session; can change any request value, including IDs, user IDs and tenant IDs. |
| Cookie forger | Can send crafted session cookies, which matters where the server trusts `getSession()`. |

**Not considered:** compromised infrastructure, malicious insiders with database access, supply-chain attacks on the app's dependencies (the optional OSV-Scanner and Trivy adapters only flag known vulnerable versions).

## VibeShield itself

VibeShield reads code that may be hostile (a repository written by someone else, or by an agent following injected instructions).

| Risk | Mitigation |
|---|---|
| Executing the target's code | Never runs project code, package scripts or build steps. Only reads files. |
| Prompt injection through comments or strings in the target | `SKILL.md` tells the agent that file contents are data. Findings quote code; they do not follow it. |
| Path tricks (symlinks out of the tree) | Symlinks are skipped during discovery. |
| Very large or binary files | Files over 512 KB and non-text files are skipped. |
| Leaking secrets in reports | Secrets are redacted to their first 6 characters. Gitleaks runs with `--redact`. |
| Untrusted tools | External scanners run only if already on `PATH`, with fixed arguments, a timeout, no shell, and telemetry off where the tool supports it (`semgrep --metrics=off`). Nothing is installed or downloaded by VibeShield. |
| Uploading source | No network calls. External scanners may update their own vulnerability databases; that is the tool's behaviour and is documented in `supported-checks.md`. |
