# Architecture

VibeShield has two halves: an agent skill that does the judgement, and a deterministic Python tool that does the triage.

```
SKILL.md + references/          agent workflow and security playbooks
        │
        ▼
scripts/vibeshield.py  ──►  vibeshield/cli.py
                               │
                               ▼
                           audit.py: discover files (skips node_modules, .next, symlinks, files > 512 KB)
                               │
            ┌──────────────────┼────────────────────┐
            ▼                  ▼                    ▼
      sqlmodel.py         jsmodel.py           scanners.py
      tables, RLS,        files, kinds,        optional Semgrep, Gitleaks,
      policies,           imports,             Trivy, OSV-Scanner adapters
      functions,          functions            (only if already installed)
      buckets                 │
            │                 ▼
            │             flow.py: from each entry point, follow calls
            │             (depth 4) and record clients, request values,
            │             identity, queries and checks
            │                 │
            └───────►  checks.py: rules VS-* produce Finding objects
                               │
                               ▼
                         deduplicate → assign IDs → fingerprint → report.py (Markdown, JSON, SARIF)
```

## Modules

| Module | Responsibility |
|---|---|
| `model.py` | `Finding`, `Location` and `Coverage` data classes. A finding validates its own fields on creation. |
| `textutil.py` | Comment stripping that keeps line numbers, bracket matching, statement boundaries with or without semicolons, secret redaction. |
| `sqlmodel.py` | A small parser for SQL migrations and `db pull` dumps: tables and columns, RLS, policies, functions, table/column/function grants and revokes, triggers, storage buckets. Decides whether a policy expression ties rows to the caller. |
| `jsmodel.py` | Classifies each source file (route, pages API, middleware, server action, Edge Function, client component, server component, module), resolves imports (`@/`, `~/`, relative) and extracts functions, including the handler passed to `Deno.serve`. |
| `flow.py` | The tracer. Tracks which variables hold a service-role client, the verified user, or request data, and which checks run on the path. |
| `catalog.py` | The rule catalogue: title, severity, root cause, attack, impact, remediation, verification and references for each rule. |
| `checks.py` | The rules themselves. |
| `scanners.py` | External scanner adapters, result parsers and cross-scanner deduplication. |
| `report.py` | Markdown, JSON and SARIF 2.1.0 output with the five report sections, plus rejected findings. |
| `review.py` | Fingerprints, baselines, and second-opinion verdicts with trace checking. |
| `fixes.py` | SQL migrations for database findings, verified by re-auditing a temporary copy of the project. |
| `cli.py` | `audit`, `inventory`, `rules`, `scanners`. |

## Design choices

- **Standard library only.** No runtime dependencies, so the skill works with any Python 3.10+ and has no supply chain to audit.
- **Text-level analysis, not a full parser.** A TypeScript AST would need Node or a native dependency. The trade-off is that some code shapes are not followed; they are listed in `limitations.md`.
- **Findings are candidates.** The tool classifies conservatively. The agent, following `SKILL.md`, validates each finding by reading the code.
- **Scanner adapters are optional and isolated.** Each adapter builds a command, runs it with a timeout, and parses its JSON. A missing tool is reported, never installed.
- **Room for an MCP server later.** `run_audit()` returns plain data and `report.to_json()` is a stable shape, so a future MCP server can wrap them without changing the checks.

## Adding a rule

1. Add the rule's text to `catalog.py`.
2. Implement it in `checks.py`, returning findings through `make()`.
3. Add at least one vulnerable and one secure fixture under `evals/fixtures/` with expected results.
4. Run `python3 evals/run_eval.py` and commit the updated results.
