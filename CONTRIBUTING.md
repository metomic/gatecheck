# Contributing to Gatecheck

This page is for people who want to change or test Gatecheck itself. To use Gatecheck, see the [README](README.md).

Issues and pull requests are welcome, especially new detection patterns, rubric improvements, and real-world cases where Gatecheck got it wrong.

Report vulnerabilities privately, not in an issue. See [SECURITY.md](SECURITY.md).

## Where things are

| Path | What it holds |
|---|---|
| [`plugin/skills/mcp-gatecheck/SKILL.md`](plugin/skills/mcp-gatecheck/SKILL.md) | The skill: the instructions the AI agent follows |
| [`plugin/skills/mcp-gatecheck/scripts/`](plugin/skills/mcp-gatecheck/scripts/) | The helper scripts (Python 3.9+, standard library only) |
| [`plugin/skills/mcp-gatecheck/references/`](plugin/skills/mcp-gatecheck/references/) | The rubric and the guides the skill reads |
| [`plugin/skills/mcp-gatecheck/assets/`](plugin/skills/mcp-gatecheck/assets/) | `rubric.json` (the machine-readable rubric) and templates |
| [`GATECHECK.md`](GATECHECK.md) | The prompt edition |
| [`tests/`](tests/) | Script tests. They run without a model |
| [`evals/`](evals/) | Cases that test the agent's judgement |
| [`docs/examples/`](docs/examples/) | Example outputs linked from the README |

## Run the tests

```bash
python3 -m unittest discover -s tests
```

- Standard library only. Nothing to install.
- No network. The tests are offline and usually finish in well under a minute.
- Some tests start small local helper processes and servers on `127.0.0.1`. The tests write these helpers themselves in temporary folders.
- They include the security regression tests. The scripts treat everything they read (server responses, packages, checkouts, findings) as untrusted.
- [`tests/test_safety_claims.py`](tests/test_safety_claims.py) pins the safety statements in the README, [PRIVACY.md](PRIVACY.md) and [SECURITY.md](SECURITY.md) to what the scripts actually do. If you change one of those statements, check that test.

## Live tests

The live tests check the scripts against npm, OSV.dev, GitHub and a public MCP server. They are skipped unless you opt in, and they need internet access:

```bash
GATECHECK_LIVE=1 python3 -m unittest discover -s tests
```

A live test can fail because a public service changed or is rate-limiting, not because of your change.

## Evals

Test cases for the agent's judgement live in [`evals/`](evals/). Some contain deliberately hostile sample data, explained in [`evals/README.md`](evals/README.md). That file also says how to run them.

## What CI runs

GitHub Actions runs the offline tests on Python 3.9 to 3.14 on Linux, macOS and Windows. It does so for every pull request, for every push to `main`, and once a week ([`.github/workflows/tests.yml`](.github/workflows/tests.yml)). CI treats an unclosed file or socket as a failure:

```bash
python -W error::ResourceWarning -m unittest discover -s tests -v
```

Three other workflows run on a schedule:

- [`live.yml`](.github/workflows/live.yml) runs the live tests every week and opens an issue if they fail.
- [`codeql.yml`](.github/workflows/codeql.yml) runs code scanning on every push to `main`, on pull requests and every Monday.
- [`quarterly-review.yml`](.github/workflows/quarterly-review.yml) opens a checklist issue each quarter for the reference content that goes stale.

## Before a release

- Run the live tests as well as the offline tests.
- Keep the version numbers in step. [`tests/test_versions.py`](tests/test_versions.py) fails if they disagree. It compares the version in `plugin/.claude-plugin/plugin.json` with the scripts, the `version` in `SKILL.md` and the two version lines in `GATECHECK.md`, and checks that the top entry in [`CHANGELOG.md`](CHANGELOG.md) is the current version. For that reason the changelog has no "Unreleased" section: write the entry when the version is bumped.
- The same test checks that the number of criteria stated in `README.md`, `GATECHECK.md`, `SKILL.md` and `rubric.md` matches `rubric.json`.
- Regenerate the examples in `docs/examples/` with the release's scripts, in a commit of their own.

## Keeping the documents consistent

- The root [README](README.md) is for users. Keep test commands and release notes out of it; they belong here.
- [`plugin/README.md`](plugin/README.md) is what plugin users see. Keep it consistent with the root README.
