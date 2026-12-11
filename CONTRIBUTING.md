# Contributing to VibeShield

Thanks for helping. The most useful contributions are:

1. **Fixtures that VibeShield gets wrong**: a small Next.js + Supabase app where it misses a real bug, or flags safe code.
2. **New checks** for authorization mistakes in the supported stack.
3. **Fixes to the references**, if a playbook is wrong or out of date.

Please follow the [Code of Conduct](CODE_OF_CONDUCT.md).

## Set up

```sh
git clone https://github.com/pranaybathini/vibeshield
cd vibeshield
python3 -m venv .venv && . .venv/bin/activate
pip install -r requirements-dev.txt
```

The tool itself has no runtime dependencies.

## Before you open a pull request

```sh
ruff check .
ruff format --check .
mypy
python3 -m unittest discover -s tests -t .
python3 evals/run_eval.py --check
```

If you changed a check or a fixture, regenerate the results with `python3 evals/run_eval.py` and commit `evals/results/`. Never edit the results files by hand.

## Adding a fixture

1. Create `evals/fixtures/<prefix>-<name>/` with the smallest app that shows the pattern. Use `v` for vulnerable, `s` for secure, `c` for challenge fixtures.
2. Add `evals/expected-results/<prefix>-<name>.json`:

   ```json
   {
     "fixture": "v11-example",
     "vulnerable": true,
     "description": "One sentence on what is wrong.",
     "expected": [{"rule_id": "VS-AUTHZ-001", "file": "app/api/things/[id]/route.ts"}]
   }
   ```

3. Fixtures must be original code. Do not copy vulnerable code from other people's repositories, and never include real keys, even revoked ones.

A fixture that currently fails is welcome: put it in the challenge suite (`"suite": "challenge"`) so it documents the gap.

## Adding a check

See [docs/architecture.md](docs/architecture.md#adding-a-rule). Every new rule needs a vulnerable and a secure fixture.

## Commits and pull requests

- Use [Conventional Commits](https://www.conventionalcommits.org/) (`feat:`, `fix:`, `docs:`, `test:`, `ci:`, `chore:`).
- Keep pull requests small and focused, and fill in the template.
- CI must pass.

By contributing, you agree that your contributions are licensed under the Apache License 2.0.
