## What this changes

<!-- One or two sentences. Link the issue if there is one. -->

## Type

- [ ] Bug fix
- [ ] New check or change to a check
- [ ] New fixture
- [ ] Documentation
- [ ] CI or tooling

## Checklist

- [ ] `ruff check .`, `ruff format --check .` and `mypy` pass
- [ ] `python3 -m unittest discover -s tests -t .` passes
- [ ] If checks or fixtures changed: I ran `python3 evals/run_eval.py` and committed `evals/results/`
- [ ] New checks have a vulnerable and a secure fixture
- [ ] Fixtures are original code and contain no real keys
- [ ] `CHANGELOG.md` is updated for user-facing changes
