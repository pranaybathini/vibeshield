# VibeShield benchmark

Three small Next.js + Supabase apps with planted vulnerabilities, a ground-truth
file that says where each one is, and a scorer that works with any static
analysis tool that writes SARIF.

| App | What it is | Planted vulnerabilities | Safe lookalikes |
|---|---|---|---|
| `apps/invoicely` | B2B invoicing: organisations, members, invoices, Stripe billing | 6 | 4 |
| `apps/pinboard` | Social app: profiles, posts, direct messages, avatars, Edge Functions | 6 | 5 |
| `apps/promptly` | AI writing app: credits, documents, OpenAI calls, sharing | 6 | 5 |

The latest VibeShield numbers are in [RESULTS.md](RESULTS.md).

The apps are not meant to run. They are just realistic enough that a reader, or
a tool, has to follow the code to tell the bug from the safe version: a service
role query with no ownership check next to one that filters on the caller, a
`SECURITY DEFINER` function that trusts its arguments next to one scoped to
`auth.uid()`, a table with RLS off next to one with RLS on and no policies.

## Ground truth

[`truth.json`](truth.json) lists, for each app:

- `vulnerabilities`: `id`, `category`, `cwe`, a one-line `summary` and
  `locations`, a list of `{file, start, end}` line ranges (inclusive, relative
  to the app folder). A vulnerability often has more than one range because a
  tool could reasonably point at more than one place, for example the policy
  that is too wide or the table it protects.
- `safe`: code that looks risky but is not, with its own ranges.

No range overlaps a range of another entry, so every reported line maps to at
most one entry.

## How scoring works

`score.py` reads one results file per app and matches by location only. It
never looks at rule IDs or messages, so any tool can be scored the same way.

- A result **hits** a vulnerability when its file is the same and its start
  line falls inside one of the vulnerability's ranges.
- **True positive**: a vulnerability hit by at least one result. It counts once
  however many results hit it; further hits are neither credit nor penalty.
- **False negative**: a vulnerability no result hit.
- **False positive**: a result that hits a safe range, or no labelled range at
  all. A result with no file or no line is also a false positive.
- **Recall** is TP / (TP + FN) and **precision** is TP / (TP + FP). Precision
  is "n/a" when a tool reported nothing.
- Results with level `note` or `none` are ignored by default; pass
  `--include-notes` to score them. When a result has no level, the SARIF
  defaults apply (the rule's `defaultConfiguration.level`, else `warning`;
  `none` for kinds other than `fail`).
- Results with kind `pass` or `notApplicable`, and results suppressed in SARIF
  (a non-empty `suppressions` list whose entries are not all `rejected`), are
  ignored.
- Only `locations[0]` of a result is used; `relatedLocations` are not.

The output has TP, FN, FP, recall and precision per app and overall, recall
per category, the IDs that were missed and every false positive with the safe
pattern it hit, if any.

Because matching is by location, a result that lands in the right place for
the wrong reason still gets credit. With ranges this narrow that is rare, but
it is a limit worth knowing about when comparing tools.

## Scoring another tool

Put one results file per app in a folder, named after the app:

```
my-tool/
  invoicely.sarif
  pinboard.sarif
  promptly.sarif
```

then run:

```
python benchmark/score.py --dir my-tool           # text
python benchmark/score.py --dir my-tool --json    # machine-readable
python benchmark/score.py --app pinboard my-tool/pinboard.sarif
```

Each file can be SARIF 2.1.0 or a plain JSON list:

```json
[{ "file": "app/api/documents/route.ts", "line": 13 }]
```

The plain form may also carry `level` and `rule`. File paths may be relative to
the app folder, start with `benchmark/apps/<app>/`, be absolute, or be
`file://` URIs; `uriBaseId` and `originalUriBaseIds` are resolved. Run the tool
on each app folder on its own (`benchmark/apps/<app>`) so results from one app
do not end up in another app's file. `score.py` uses only the Python standard
library.

## Re-running VibeShield

```
python benchmark/run.py            # run, score, rewrite RESULTS.md
python benchmark/run.py --check    # fail if the numbers changed
python benchmark/run.py --keep out # also keep the SARIF files as out/<app>.sarif
```

`run.py` audits each app with `scripts/vibeshield.py audit benchmark/apps/<app>
--format sarif`, scores the SARIF with `score.py` and writes `RESULTS.md`.
`--check` compares the per-app counts, missed IDs and false-positive locations
with the ones recorded in the committed `RESULTS.md`, and exits 1 on any
difference.

## Honest limits

The apps, the ground truth and VibeShield were written by the same author, and
the planted bugs are the kinds VibeShield was designed to look for. The
numbers say how VibeShield behaves on code it was built for, not how it would
do on real applications. On a blind copy (comments that named a bug removed), a Supabase RLS checker found 2 of 18 with 2 false positives, and three Claude reviews (with VibeShield, with another security skill, with no skill) each found 17 of 18 with none. The benchmark is too small and too easy to tell careful reviews apart; see [held-out tests](../docs/held-out-tests.md) for larger ones. Results
from other tools, and new apps written by other people, are the most useful
contributions.

## Adding an app

- Write original code only. Never copy a real project, and never reproduce a
  real third-party vulnerability, disclosed or not, even with names changed.
  The apps are invented, and so are their bugs.
- Keep it small: a migration or two, a handful of routes, components or Edge
  Functions. Each file should look like something a person, or a coding
  agent, would plausibly write.
- Plant a few vulnerabilities and at least as many safe lookalikes. A safe
  lookalike should be close enough to a planted bug that a tool matching on
  shape alone would flag it.
- Add the app to `truth.json` with IDs that start with a short app prefix
  (`INV-1`, `INV-S1`). Give each vulnerability a category, at least one CWE and
  every range a tool could reasonably point at, and keep ranges as narrow as
  the code allows. Ranges of different entries must not overlap.
- Run `python -m unittest tests.test_benchmark`; it checks that every file in
  `truth.json` exists, every range is inside its file and no ranges overlap.
- Run `python benchmark/run.py` and commit the new `RESULTS.md`, including the
  misses. A benchmark the tool aces teaches nothing.

## History

The numbers moved twice while the benchmark was being built, and the second
move matters for how much the current score means.

| State | Found | False positives |
|---|---|---|
| 0.1.0 checks, before the payment, key and rate-limit rules | 12 of 18 | 0 |
| With VS-PAY-001, VS-PAY-002, VS-KEY-002 and VS-RATE-001 (written without looking at these apps) | 15 of 18 | 0 |
| After fixing statement parsing for code written without semicolons | 18 of 18 | 0 |

The last three misses (an IDOR through an awaited route param, a client-sent
price, a user id from the query string) all had one cause: the tracer read a
statement up to the next `;`, so in semicolon-free code it swallowed the rest
of the function and lost track of variables. That fix is general, has its own
regression fixtures (`evals/fixtures/v15-no-semicolons-idor` and
`s15-no-semicolons-owner-filter`) and changed nothing on the other fixtures or
on the projects in docs/field-testing.md, but it was found by reading this
benchmark's misses. From that point on these apps are no longer a held-out
test. New apps written after a change are the honest way to measure it.
