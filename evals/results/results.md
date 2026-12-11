# VibeShield evaluation results

VibeShield 0.1.0, built-in checks only (no external scanners). Regenerate with `python3 evals/run_eval.py`.

## Core suite

Core suite: 23 vulnerable and 23 secure fixtures, written together with the checks.

| Metric | Value |
|---|---|
| True positives | 32 |
| False positives | 0 |
| False negatives | 0 |
| Precision | 1.000 |
| Recall | 1.000 |
| Secure fixtures with any false positive | 0 of 23 |

### Coverage by category

| Category | Expected | Detected |
|---|---|---|
| abuse | 1 | 1 |
| auth | 5 | 5 |
| authentication | 3 | 3 |
| authz | 5 | 5 |
| cross-tenant | 1 | 1 |
| identity | 1 | 1 |
| idor | 2 | 2 |
| payments | 2 | 2 |
| rls | 4 | 4 |
| rpc | 1 | 1 |
| secrets | 3 | 3 |
| ssrf | 1 | 1 |
| storage | 2 | 2 |
| xss | 1 | 1 |

### Per fixture

| Fixture | Type | Expected | TP | FP | FN | Notes |
|---|---|---|---|---|---|---|
| s01-public-catalog | secure | 0 | 0 | 0 | 0 | - |
| s02-post-fetch-ownership | secure | 0 | 0 | 0 | 0 | - |
| s03-cross-file-owner-filter | secure | 0 | 0 | 0 | 0 | - |
| s04-userid-validated | secure | 0 | 0 | 0 | 0 | - |
| s05-server-only-key | secure | 0 | 0 | 0 | 0 | - |
| s06-admin-role-from-db | secure | 0 | 0 | 0 | 0 | - |
| s07-tenant-membership | secure | 0 | 0 | 0 | 0 | - |
| s08-storage-folder-scoped | secure | 0 | 0 | 0 | 0 | - |
| s09-rpc-guarded | secure | 0 | 0 | 0 | 0 | - |
| s10-rls-backed-route | secure | 0 | 0 | 0 | 0 | - |
| s11-stripe-webhook-signed | secure | 0 | 0 | 0 | 0 | - |
| s12-server-price-lookup | secure | 0 | 0 | 0 | 0 | - |
| s13-publishable-key-only | secure | 0 | 0 | 0 | 0 | - |
| s14-rate-limited-ai-route | secure | 0 | 0 | 0 | 0 | - |
| s15-no-semicolons-owner-filter | secure | 0 | 0 | 0 | 0 | - |
| s16-escaped-html | secure | 0 | 0 | 0 | 0 | - |
| s17-allowlisted-fetch | secure | 0 | 0 | 0 | 0 | - |
| s18-safe-next-path | secure | 0 | 0 | 0 | 0 | - |
| s19-signed-url-stored-path | secure | 0 | 0 | 0 | 0 | - |
| s20-app-metadata-role | secure | 0 | 0 | 0 | 0 | - |
| s21-cron-secret-required | secure | 0 | 0 | 0 | 0 | - |
| s22-policy-tightened-later | secure | 0 | 0 | 0 | 0 | - |
| s23-app-metadata-role-policy | secure | 0 | 0 | 0 | 0 | - |
| v01-missing-rls | vulnerable | 1 | 1 | 0 | 0 | - |
| v02-permissive-policy | vulnerable | 1 | 1 | 0 | 0 | - |
| v03-idor-cross-file | vulnerable | 1 | 1 | 0 | 0 | - |
| v04-client-supplied-userid | vulnerable | 1 | 1 | 0 | 0 | - |
| v05-service-role-in-client | vulnerable | 2 | 2 | 0 | 0 | - |
| v06-frontend-only-authz | vulnerable | 1 | 1 | 0 | 0 | - |
| v07-cross-tenant | vulnerable | 1 | 1 | 0 | 0 | - |
| v08-storage-no-owner | vulnerable | 1 | 1 | 0 | 0 | - |
| v09-rpc-definer | vulnerable | 1 | 1 | 0 | 0 | - |
| v10-getsession-server | vulnerable | 2 | 2 | 0 | 0 | - |
| v11-stripe-webhook-unsigned | vulnerable | 1 | 1 | 0 | 0 | - |
| v12-client-price-checkout | vulnerable | 1 | 1 | 0 | 0 | - |
| v13-openai-key-in-browser | vulnerable | 1 | 1 | 0 | 0 | - |
| v14-ai-route-no-ratelimit | vulnerable | 1 | 1 | 0 | 0 | - |
| v15-no-semicolons-idor | vulnerable | 1 | 1 | 0 | 0 | - |
| v16-stored-xss | vulnerable | 1 | 1 | 0 | 0 | - |
| v17-ssrf-fetch-url | vulnerable | 1 | 1 | 0 | 0 | - |
| v18-open-redirect-next | vulnerable | 2 | 2 | 0 | 0 | - |
| v19-signed-url-client-path | vulnerable | 1 | 1 | 0 | 0 | - |
| v20-metadata-role-admin | vulnerable | 2 | 2 | 0 | 0 | - |
| v21-cron-secret-optional | vulnerable | 3 | 3 | 0 | 0 | - |
| v22-policy-loosened-later | vulnerable | 2 | 2 | 0 | 0 | - |
| v23-metadata-role-policy | vulnerable | 3 | 3 | 0 | 0 | - |

## Challenge suite

Challenge suite: fixtures written after the checks were frozen, using code shapes the core suite does not. Misses here are known gaps, kept on purpose.

| Metric | Value |
|---|---|
| True positives | 4 |
| False positives | 0 |
| False negatives | 0 |
| Precision | 1.000 |
| Recall | 1.000 |
| Secure fixtures with any false positive | 0 of 1 |

### Coverage by category

| Category | Expected | Detected |
|---|---|---|
| authentication | 1 | 1 |
| idor | 3 | 3 |

### Per fixture

| Fixture | Type | Expected | TP | FP | FN | Notes |
|---|---|---|---|---|---|---|
| c01-pages-router-admin-const | vulnerable | 1 | 1 | 0 | 0 | - |
| c02-match-filter-idor | vulnerable | 1 | 1 | 0 | 0 | - |
| c03-formdata-action | vulnerable | 1 | 1 | 0 | 0 | - |
| c04-arrow-route-no-auth | vulnerable | 1 | 1 | 0 | 0 | - |
| c05-helper-function-policy | secure | 0 | 0 | 0 | 0 | - |

## Field suite

Field suite: original code that reproduces shapes found while running VibeShield on real Next.js and Supabase projects (pg_dump schemas, Edge Functions, Pages Router clients, column-level privilege escalation). No third-party code or findings are included.

| Metric | Value |
|---|---|
| True positives | 2 |
| False positives | 0 |
| False negatives | 0 |
| Precision | 1.000 |
| Recall | 1.000 |
| Secure fixtures with any false positive | 0 of 4 |

### Coverage by category

| Category | Expected | Detected |
|---|---|---|
| authentication | 1 | 1 |
| rls | 1 | 1 |

### Per fixture

| Fixture | Type | Expected | TP | FP | FN | Notes |
|---|---|---|---|---|---|---|
| f01-self-promote-admin | vulnerable | 1 | 1 | 0 | 0 | - |
| f02-edge-function-no-auth | vulnerable | 1 | 1 | 0 | 0 | - |
| f03-pgdump-quoted-schema | secure | 0 | 0 | 0 | 0 | - |
| f04-pages-router-client-session | secure | 0 | 0 | 0 | 0 | - |
| f05-edge-function-authenticated | secure | 0 | 0 | 0 | 0 | - |
| f06-role-column-trigger-guard | secure | 0 | 0 | 0 | 0 | - |

## How to read these numbers

The core fixtures were written by the same author as the checks, so they measure whether the checks behave as designed and catch regressions. They are not an estimate of detection rates on real applications; the challenge suite is a first, small step toward that. Each secure fixture contains a pattern that looks risky but is protected (a public `using (true)` catalogue, a signature-verified webhook, a post-fetch ownership check, a SECURITY DEFINER trigger, and so on). New fixtures, especially ones that currently fail, are the most useful contribution to this project.
