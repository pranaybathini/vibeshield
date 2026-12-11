# Verification: the second-opinion pass

Load this after the triage has run and you have a JSON report. The goal is to stop two failures: real findings dismissed because a pattern looked familiar, and false alarms passed on because nobody read the code. A second reviewer tries to **disprove** each finding. What survives is confirmed; what cannot be settled stays open; what is disproved is rejected, with the control that blocks it.

## Who reviews

- **If you can start a subagent, use one.** Give it a fresh context with only this file, the finding list below and read access to the project. It must not see your own conclusions, so it cannot anchor on them.
- **If you cannot,** do a separate pass yourself after the triage: reload this file, take the findings one at a time, and re-read the code from the entry point instead of relying on what you remember from step 3 of the workflow.

The reviewer follows the same safety boundaries as the skill: read files only, never run the project, never send code anywhere.

## What the reviewer gets

For each vulnerability in `vibeshield-report.json` (skip `kind: "improvement"`), pass:

- `fingerprint`
- `rule_id` and `title`
- `locations` (file, line, note)
- `evidence`
- `preconditions`

Paths are relative to the audited project root, which is also the root the trace is checked against.

## How to try to disprove a finding

Work through these for every finding, in order, and stop at the first one that settles it.

1. **Read every cited line.** Open each location and evidence line. If the code is not what the evidence says (a different client, a different filter, a renamed variable), note it.
2. **Trace the input to the sink.** Start at the entry point (route handler, server action, `pages/api` handler, Edge Function). Follow the request value (`params`, `searchParams`, body, `formData`, headers) through every call to the query, RPC, storage call or privileged write. Write down each hop as `file:line`.
3. **Look for a control on that path.** Use the list in `authorization-analysis.md`:
   - the query runs with the user-scoped client and the table has an owner policy (check the policy in the migrations or `db pull` dump, not its name);
   - an owner filter whose value comes from `getUser()` / `getClaims()`, not from the request;
   - a membership or role check for the caller, whose result is acted on, before the query;
   - a comparison after the fetch that returns an error before any data leaves;
   - for database rules: the grant, revoke, trigger or column privilege that stops the write, from `supabase-security.md`.
   A control counts only if it is on the same server path and runs before the data is returned or changed. A check in a client component, a hidden button, or a `middleware.ts` matcher that does not cover this route is not a control.
4. **Check the preconditions.** Is the entry point reachable (is the route exported, is the function deployed with `verify_jwt` as assumed)? Does the attacker need something they cannot get? Is the exposed data actually private, or a deliberately public catalogue?
5. **Decide.**

## Verdicts

| Verdict | When | Effect |
|---|---|---|
| `confirmed` | You traced the path end to end, every hop is cited, and no control on it stops the attack. | Classification becomes Confirmed. |
| `needs_validation` | Part of the path could not be read: a helper outside the repository, a policy that may live only in the dashboard, a dynamic import you could not resolve. | Classification becomes Unverified. It still counts towards `--fail-on`. |
| `rejected` | You found a **concrete control** that blocks the attack, and you can cite the line where it runs. | Removed from the count and the gate; listed in the report as rejected with your reason. |

Rules for rejecting:

- Name the control and cite it: "line 15 returns 404 unless `invoice.owner_id === user.id`". The trace must include that line.
- "Probably fine", "looks like internal tooling", "the IDs are UUIDs", "only admins know this URL" and "RLS is enabled" (without the policy and the client that makes it apply) are not reasons. When in doubt, use `needs_validation`.
- A deliberately public table or bucket is a valid rejection only when you cite what shows it is public by design and confirm no private column is exposed.
- If the finding is real but the severity is wrong, keep it `confirmed` and say so in the reason. Do not reject it.

## Output: `verdicts.json`

Write one file with one entry per finding you reviewed. The format is fixed; the CLI rejects anything else.

```json
{
  "verdicts": [
    {
      "fingerprint": "dd578052d00808b33401",
      "verdict": "confirmed",
      "reason": "One or two sentences: what the attacker gets, or which control blocks it.",
      "trace": [
        "app/api/bookings/[id]/route.ts:14 id comes from the URL params",
        "lib/bookings.ts:5 service-role client, so RLS does not apply",
        "lib/bookings.ts:9 only filter is .eq('id', bookingId)"
      ]
    }
  ]
}
```

- `fingerprint`: copied exactly from the report.
- `verdict`: `confirmed`, `needs_validation` or `rejected`.
- `reason`: required, never empty.
- `trace`: a list of strings, each starting with `path:line` (relative to the project root) and then what that line shows. Required for `confirmed` and `rejected`; recommended for `needs_validation` to show how far you got.

**The trace must cite real lines.** When the verdicts are applied, the CLI checks every trace entry: the file must exist inside the project and the line must exist in it. A verdict with a bad reference is ignored and the report says so. A verdict whose fingerprint no longer matches any finding (because the code changed) is also ignored as stale. Do not guess line numbers; copy them from the file you read.

A complete example, with one entry that matches the `v03-idor-cross-file` evaluation fixture and two illustrative entries for code that is not in this repository, is in [`examples/verdicts.example.json`](../examples/verdicts.example.json). The illustrative fingerprints match nothing, so the CLI reports them as stale when you run the example against the fixture.

## Applying the verdicts

```sh
python3 <skill-dir>/scripts/vibeshield.py audit <target> --format both \
  --output <target>/.vibeshield --verdicts <target>/.vibeshield/verdicts.json
```

The report notes every verdict it ignored (stale fingerprint or a bad trace reference). Fix or drop those entries and run again.

In the final report, give each rejected finding its reason and the control's location, so the reader can check the rejection.

## Before the file is committed

A `rejected` verdict hides a finding from `--fail-on`, in CI as well as locally. Tell the user:

- to read each rejection and check the cited control before committing `verdicts.json`;
- to keep it under code review and CODEOWNERS, as described in `docs/ci.md`, so a change cannot add a rejection for its own finding unreviewed.

Never commit the file yourself, and never write a rejection in order to make a build pass.
