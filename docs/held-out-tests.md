# Held-out tests

The fixtures and the benchmark in this repository were written by the same author as the checks, so they show that the checks do what they were built to do. This page records two tests on code the checks were not built for, including the results that do not flatter VibeShield.

The test apps are not in this repository. Publishing them would turn them into one more set of fixtures that the rules could be tuned against.

## How the tests were built

Each test is three original Next.js + Supabase apps, written by separate coding agents from short product briefs, about 10,000 lines in total. Each test plants 36 vulnerabilities and 24 safe lookalikes (code that looks like a bug but is protected), with a ground-truth file that lists the lines a reviewer could reasonably point at.

- **Test A** used the bug classes VibeShield already knew plus new ones: stored XSS, SSRF, open redirects, roles in `user_metadata`, optional cron secrets, signed URLs for a caller-chosen path, races on credits and coupons, and policies loosened by a later migration.
- **Test B** was written after the rules for Test A's misses were added, by new authors, with at most half of its bugs taken from a list of known classes.

Reviews were run blind: the apps were copied with comments that named a bug removed. "Found" means the finding points into the ground-truth range for that bug; a finding anywhere else counts as a false positive. Every number below is one run.

## Results

### The triage tool on its own

| Test | Found | False positives |
|---|---|---|
| Test A, before the seven rules added in 0.1.0 | 9 of 36 | 15 |
| Test A, after them | 19 of 36 | 14 |
| Test B (fresh) | 10 of 36 | 14 |

The tool is triage, not a verdict. On unfamiliar code it finds a minority of the bugs and raises a dozen or more false alarms. In Test A, most false alarms came from VS-AUTH-001 and VS-AUTHZ-001 pointing at a function's first line rather than the line in the ground truth, and from VS-AUTH-002 on `getSession()` calls whose result does not decide access. Test A's second row is only partly held out, because the new rules were chosen from its misses.

A Supabase-specific RLS checker run on Test A found 0 of 36 with 4 false positives.

### An agent reviewing the whole app

| Test | Reviewer | Found | False positives |
|---|---|---|---|
| A | Claude with the VibeShield skill (before the race-condition step) | 34 of 36 | 0 |
| A | Claude with another open-source security skill | 35 of 36 | 0 |
| A | Claude with no skill | 33 of 36 | 3 |
| B | Claude with the VibeShield skill (0.1.0) | 36 of 36 | 0 |
| B | Claude with no skill | 35 of 36 | 0 |

The skill reviews' misses, and the plain review's one miss in Test B, were all races: a coupon redeemed twice, credits spent twice. The race-condition step (`references/race-conditions.md`) was added after Test A, and the one bug the skill caught in Test B that the plain review missed was a race. A review cost roughly 300,000 to 380,000 tokens; in Test B the skill's run used about 8% more tokens and took nearly twice as long as the plain one.

## What this means

- A strong model reviewing a small app with care already finds most of these bugs. The skill's measured lift on top of that is small: one bug out of 36 in each test, and no false positives where the plain review had three, in one run per reviewer. In Test A another open-source security skill did one bug better. That is not enough to claim a detection rate.
- What VibeShield adds beyond a careful review is repeatability: the same checklist every time, a deterministic scan that runs in seconds in CI and blocks only new findings, a second opinion whose citations are checked against the files, and SQL fixes that are verified by re-running the audit.
- Do not run the triage tool alone and treat its output as the review. Use it inside the skill's workflow, or as a CI gate with a reviewed baseline.

## What would make these numbers stronger

- More runs per reviewer, to see how much of the difference is noise.
- Apps written by people, not only by agents.
- Apps based on real, already-fixed vulnerabilities, with permission.
- Other tools run on the same apps with their own best configuration.

Contributions of any of these are welcome; see [CONTRIBUTING.md](../CONTRIBUTING.md).
