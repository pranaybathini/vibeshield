# VibeShield benchmark results

Date: 2026-12-11. VibeShield 0.1.0, built-in checks only, SARIF output scored with `benchmark/score.py` against `benchmark/truth.json` (version 1). Regenerate with `python benchmark/run.py`.

| App | True positives | Missed | False positives | Recall | Precision |
|---|---|---|---|---|---|
| invoicely | 6 | 0 | 0 | 100.0% | 100.0% |
| pinboard | 6 | 0 | 0 | 100.0% | 100.0% |
| promptly | 6 | 0 | 0 | 100.0% | 100.0% |
| **Overall** | 18 | 0 | 0 | 100.0% | 100.0% |

## Recall by category

| Category | Found | Planted | Recall |
|---|---|---|---|
| client-price | 1 | 1 | 100.0% |
| client-userid | 1 | 1 | 100.0% |
| definer-function | 2 | 2 | 100.0% |
| getsession-server | 1 | 1 | 100.0% |
| idor | 1 | 1 | 100.0% |
| missing-auth | 3 | 3 | 100.0% |
| missing-rate-limit | 1 | 1 | 100.0% |
| missing-rls | 1 | 1 | 100.0% |
| permissive-policy | 2 | 2 | 100.0% |
| privilege-column | 2 | 2 | 100.0% |
| secret-in-browser | 1 | 1 | 100.0% |
| storage | 1 | 1 | 100.0% |
| webhook-signature | 1 | 1 | 100.0% |

## Missed vulnerabilities

None.

## False positives

None.

## Read this before quoting the numbers

The benchmark apps, their ground truth and VibeShield were all written by the same author. The apps are small and the planted bugs are the kinds VibeShield was designed to look for, so these numbers show how the tool behaves on code it was built for, not how it would do on real applications. No other tools have been run on this benchmark. Any tool that writes SARIF can be scored the same way: put its output in a folder as `<app>.sarif` for each app and run `python benchmark/score.py --dir FOLDER`. See `benchmark/README.md`.

<!-- benchmark-numbers: {"invoicely": {"false_positives": [], "fn": 0, "fp": 0, "missed": [], "tp": 6}, "overall": {"fn": 0, "fp": 0, "tp": 18}, "pinboard": {"false_positives": [], "fn": 0, "fp": 0, "missed": [], "tp": 6}, "promptly": {"false_positives": [], "fn": 0, "fp": 0, "missed": [], "tp": 6}} -->
