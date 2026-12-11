# Repository settings

Settings for the GitHub repository that are not stored in files. Run these once the repository is public (several need a public repository on a free plan).

```sh
REPO=pranaybathini/vibeshield

# Dependabot alerts and security updates
gh api -X PUT repos/$REPO/vulnerability-alerts
gh api -X PUT repos/$REPO/automated-security-fixes

# Secret scanning and push protection (free for public repositories)
gh api -X PATCH repos/$REPO -F 'security_and_analysis[secret_scanning][status]=enabled' \
  -F 'security_and_analysis[secret_scanning_push_protection][status]=enabled'

# Private vulnerability reporting
gh api -X PUT repos/$REPO/private-vulnerability-reporting
```

## Branch ruleset for `main`

Create in Settings → Rules → Rulesets, or with the API:

```sh
gh api -X POST repos/pranaybathini/vibeshield/rulesets --input - <<'JSON'
{
  "name": "main",
  "target": "branch",
  "enforcement": "active",
  "conditions": {"ref_name": {"include": ["~DEFAULT_BRANCH"], "exclude": []}},
  "rules": [
    {"type": "deletion"},
    {"type": "non_fast_forward"},
    {"type": "pull_request", "parameters": {
      "required_approving_review_count": 0,
      "dismiss_stale_reviews_on_push": true,
      "require_code_owner_review": false,
      "require_last_push_approval": false,
      "required_review_thread_resolution": true}},
    {"type": "required_status_checks", "parameters": {
      "strict_required_status_checks_policy": true,
      "required_status_checks": [
        {"context": "Lint, type check and test (3.10)"},
        {"context": "Lint, type check and test (3.13)"},
        {"context": "Evaluation"}]}}
  ]
}
JSON
```

`required_approving_review_count` is 0 because the project has one maintainer; raise it when there are more.

## Releasing

1. Update `CHANGELOG.md` and `__version__` in `scripts/vibeshield/__init__.py`.
2. Run `python3 evals/run_eval.py` and commit the results.
3. Tag `vX.Y.Z` on `main` and create a GitHub release from the changelog entry.
