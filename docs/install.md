# Installing VibeShield

VibeShield comes in two parts that you can install together or separately:

- **The skill** (`SKILL.md` and `references/`): tells a coding agent how to audit, verify findings and write the report.
- **The command-line tool** (`scripts/vibeshield.py`, or the `vibeshield` command): the deterministic triage the skill runs. It needs Python 3.10 or later and nothing else.

Every method that installs the skill also brings the tool along, because the skill runs it from its own folder. The commands below fetch from `github.com/pranaybathini/vibeshield`, so they work once that repository is public.

## Claude Code plugin

The repository is its own plugin marketplace. In Claude Code:

```text
/plugin marketplace add pranaybathini/vibeshield
/plugin install vibeshield@vibeshield
```

The first command registers the marketplace (named `vibeshield`); the second installs the `vibeshield` plugin from it. Recent Claude Code versions also accept both steps in one:

```text
/plugin install vibeshield --marketplace pranaybathini/vibeshield
```

The plugin holds a single skill, the repository's root `SKILL.md`. Ask Claude Code to "audit this app with VibeShield" and it loads the skill. To update later, run `/plugin marketplace update vibeshield`; to remove it, `/plugin uninstall vibeshield@vibeshield`.

## The skills CLI (Claude Code, Codex, Cursor and others)

The open-source [`skills`](https://github.com/vercel-labs/skills) command installs a skill from a GitHub repository into the folder each agent reads:

```sh
npx skills add pranaybathini/vibeshield                 # asks which agents to install for
npx skills add pranaybathini/vibeshield -a claude-code  # Claude Code only
npx skills add pranaybathini/vibeshield -a codex        # OpenAI Codex
npx skills add pranaybathini/vibeshield -a cursor       # Cursor
npx skills add pranaybathini/vibeshield -g -a claude-code  # for your user, in every project
```

Without `-g` the skill goes into the current project; with `-g` it goes into your user-level skills folder. VibeShield is developed and evaluated with Claude Code; other agents can follow the same `SKILL.md` but have not been tested.

## Manual copy

Clone the repository into your Claude Code skills folder:

```sh
# For your user, available in every project
git clone https://github.com/pranaybathini/vibeshield ~/.claude/skills/vibeshield

# Or for one project only, from that project's root
git clone https://github.com/pranaybathini/vibeshield .claude/skills/vibeshield
```

The folder must be named `vibeshield` and hold `SKILL.md` at its top level. Update with `git -C ~/.claude/skills/vibeshield pull`.

Pin a release if you want a fixed version: `git clone --branch v0.1.0 ...`.

## The command-line tool on its own

You can run the tool without any agent, for example in CI or a pre-commit hook.

From a checkout, with no installation:

```sh
git clone https://github.com/pranaybathini/vibeshield
python3 vibeshield/scripts/vibeshield.py audit path/to/app
```

As a command on your `PATH` (the package defines a `vibeshield` entry point and has no dependencies):

```sh
pipx install git+https://github.com/pranaybathini/vibeshield
vibeshield --version
vibeshield audit path/to/app --format all --output .vibeshield/report --fail-on high
```

`pip install git+https://github.com/pranaybathini/vibeshield` inside a virtual environment works the same way. Add `@v0.1.0` to the URL to install a specific release.

## GitHub Actions

See [ci.md](ci.md) for the `pranaybathini/vibeshield` action, baselines and verdicts in CI.

## What the tool does and does not do on your machine

It reads files under the path you give it and writes reports where you tell it to. It does not install anything, run your project's code or package scripts, or make network calls of its own. The optional scanner adapters (Semgrep, Gitleaks, Trivy, OSV-Scanner) run only if those tools are already installed and you ask for them with `--scanners`; some of them update their own vulnerability databases when they run. See [threat-model.md](threat-model.md) and [supported-checks.md](supported-checks.md).
