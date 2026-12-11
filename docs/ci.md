# Running VibeShield in CI

VibeShield ships a GitHub Action that audits your app on every push and pull request, shows the report in the job summary, sends the findings to GitHub code scanning as SARIF, and fails the job when a change brings in a vulnerability at or above the severity you choose.

The action runs the same stdlib-only Python tool as the skill. It reads files only: it never installs packages from the network, runs your project's code, or sends your source anywhere.

## Quick start

Add `.github/workflows/vibeshield.yml`:

```yaml
name: VibeShield

on:
  push:
    branches: [main]
  pull_request:

permissions:
  contents: read

jobs:
  audit:
    runs-on: ubuntu-latest
    timeout-minutes: 10
    permissions:
      contents: read          # read the code
      security-events: write  # upload SARIF to code scanning
    steps:
      - uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1 # v7.0.1
        with:
          persist-credentials: false
      - uses: pranaybathini/vibeshield@v0.1.0
        with:
          fail-on: high
```

That is the whole setup. Each run:

1. Audits the repository (or the directory in `path`).
2. Appends the Markdown report to the job summary.
3. Uploads the SARIF report to code scanning, under the category `vibeshield`. This happens before the gate, so the alerts are there even when the job fails.
4. Fails the job when a vulnerability at or above `fail-on` is found.

For supply-chain safety, pin the action to a full commit SHA rather than the tag once you have reviewed a release, the same way the checkout step is pinned above: `uses: pranaybathini/vibeshield@<40-character SHA> # v0.1.0`. Dependabot keeps SHA pins up to date.

## Inputs

| Input | Default | What it does |
|---|---|---|
| `path` | `.` | Directory to audit, relative to the repository root. Use it for monorepos, for example `apps/web`. |
| `fail-on` | `high` | `critical`, `high`, `medium`, `low` or `none`. With `none` the job never fails on findings. |
| `baseline` | | A baseline file. Only findings that are not in it count towards `fail-on`. |
| `verdicts` | | A reviewed verdicts file. Findings it rejects never count. |
| `sarif-file` | `vibeshield.sarif` | Where to write the SARIF report. |
| `upload-sarif` | `true` | Set to `false` to skip the upload to code scanning. The gate still runs. |
| `python-version` | `3.12` | Python used to run VibeShield (3.10 or later). |

## Outputs

| Output | Meaning |
|---|---|
| `findings` | Vulnerabilities reported. Improvements and rejected findings are not counted. |
| `new-findings` | Vulnerabilities not in the baseline. Equal to `findings` when there is no baseline. |
| `sarif-file` | Path of the SARIF report. |
| `json-file`, `markdown-file` | Paths of the JSON and Markdown reports, for example to upload as an artifact. |

To keep the reports, give the action step an `id` and add:

```yaml
      - uses: actions/upload-artifact@<pinned SHA> # v4 or later
        if: ${{ !cancelled() }}
        with:
          name: vibeshield-report
          path: |
            ${{ steps.vibeshield.outputs.json-file }}
            ${{ steps.vibeshield.outputs.markdown-file }}
```

## Adopting VibeShield on an existing app: baselines

An existing codebase may already have findings. To stop new ones without fixing everything first, record the current findings in a baseline and commit it.

```sh
python3 scripts/vibeshield.py baseline path/to/app -o .vibeshield-baseline.json
git add .vibeshield-baseline.json
git commit -m "Add VibeShield baseline"
```

Then point the action at it:

```yaml
      - uses: pranaybathini/vibeshield@v0.1.0
        with:
          fail-on: high
          baseline: .vibeshield-baseline.json
```

How it behaves:

- A finding is identified by its fingerprint: the rule, the file and the text of the line it points at. Moving code up or down a file keeps the fingerprint; editing that line or moving it to another file makes it a new finding.
- Findings in the baseline are reported as "Unchanged" and still appear in the report and in code scanning. They just do not fail the job.
- The baseline is a debt list, not an approval. Review it, work it down, and regenerate it after fixes so fixed findings cannot quietly come back as "known".

## Second-opinion verdicts

The agent skill can run a second-opinion pass (see [references/verification.md](../references/verification.md)) that tries to disprove each finding by reading the code. Its output is a `verdicts.json` file in which each finding is marked `confirmed`, `needs_validation` or `rejected`, with a reason and a trace of `file:line` references. Pass it with `--verdicts` on the command line or the `verdicts` input here:

```yaml
      - uses: pranaybathini/vibeshield@v0.1.0
        with:
          verdicts: .vibeshield/verdicts.json
```

- `confirmed` marks the finding as Confirmed in the report.
- `needs_validation` marks it as Unverified. It still counts.
- `rejected` removes it from the count and from the gate. It is listed in the report and sent to code scanning as a suppressed result, with the reason.

A verdict is ignored, with a note in the report, if its fingerprint no longer matches a finding (the code changed) or if its trace cites a file or line that does not exist.

**Treat the verdicts file like code that can switch off your security checks, because it can.** A single `rejected` entry hides a finding from the gate. So:

- Commit a verdicts file only after a person has read each rejection and agrees that the blocking control it names is real.
- Review every change to it in a pull request, like any other code.
- Put it, and the baseline, under [CODEOWNERS](https://docs.github.com/en/repositories/managing-your-repositorys-settings-and-features/customizing-your-repository/about-code-owners) and turn on "Require review from Code Owners" in your branch rules, so a pull request cannot add a rejection for its own finding without a security owner approving it:

  ```
  # .github/CODEOWNERS
  /.vibeshield-baseline.json   @your-org/security
  /.vibeshield/verdicts.json   @your-org/security
  ```

- Protect the workflow file the same way, since it decides which baseline and verdicts are used.

## Code scanning and private repositories

The SARIF upload uses `github/codeql-action/upload-sarif`. Code scanning is free on public repositories. On a private repository it needs GitHub Advanced Security (GitHub Code Security); without it the upload step fails.

If you do not have it, set `upload-sarif: false`. You keep the report in the job summary and the `fail-on` gate, and you can drop `security-events: write` from the job permissions:

```yaml
    permissions:
      contents: read
    steps:
      - uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1 # v7.0.1
        with:
          persist-credentials: false
      - uses: pranaybathini/vibeshield@v0.1.0
        with:
          upload-sarif: false
```

## Pull requests from forks

Workflows triggered by `pull_request` from a fork get a read-only token, so they cannot upload SARIF. The action detects this, skips the upload with a notice, and still applies the gate and writes the job summary. The findings reach code scanning on the next push to your default branch.

Do not switch to `pull_request_target` to get a write token for fork pull requests. That trigger runs with your repository's permissions, and checking out the fork's code under it is a well-known way to leak secrets and tokens.

## Running the same checks without GitHub Actions

Any CI system with Python 3.10 or later can run the CLI from a checkout of this repository:

```sh
python3 scripts/vibeshield.py audit path/to/app \
  --format all --output .vibeshield/report \
  --baseline .vibeshield-baseline.json \
  --fail-on high
```

The exit code is `0` when nothing at or above the level was found and `2` when something was. With `--baseline`, only new findings count; rejected verdicts never count. Any other non-zero code means the audit did not complete, for example because the directory does not exist or the baseline or verdicts file cannot be read. Invalid command-line options also exit with `2` (with a usage message on stderr), so a script should check that the report was written before reading `2` as "findings". The GitHub Action does this for you.

## Ready-made fixes

For database findings where a safe fix can be written mechanically, `vibeshield fix PATH --output FILE` writes a SQL migration and re-scans to check that it closes the findings. Review the migration before you apply it, and apply it through your normal migration process, not from CI.
