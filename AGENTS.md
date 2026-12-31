# Repository Guidelines

## Project Structure

- `vulndex/` contains all product code. `cli.py` defines the `vulndex`, `cvelens` and legacy `cve-scanner` entry points, and `scanner.py` coordinates scans.
- Keep source integrations in `vulndex/sources/`, dependency file readers in `vulndex/parsers.py`, version rules in `vulndex/versions.py`, and output formats in `vulndex/reports/`.
- `scripts/` and `open_cve_scanner/` only keep old import paths working for 1.x. Do not add code there.
- `tests/` contains the pytest suite. Put reusable fixtures in `tests/conftest.py` and sample files in `tests/fixtures/`. `tests/contracts/` protects CLI and report compatibility, and `tests/packaging/` checks the built distributions.
- `docs/usage.md` is the user guide, and `docs/design/` holds the specifications. `SKILL.md` and `references/` are the agent skill.
- `tools/` contains development tools that are not shipped.

When you add, move or remove a shipped module, update `tests/packaging/wheel_files.txt`.

## Build and Local Development

Use Python 3.9 or newer in a virtual environment. Run these commands from the repository root.

- `python -m pip install -e '.[dev]'` installs the editable package, CLI entry points, and development tools.
- `vulndex --help` lists local CLI commands and options.
- `python -m pip wheel . --no-deps -w dist/` builds a wheel in `dist/`.
- `pre-commit install` enables Ruff and file hygiene checks on commit.

## Coding Style and Naming

Use four spaces per indentation level, `snake_case` for modules and functions, and `PascalCase` for classes. Keep syntax compatible with Python 3.9. Ruff targets 120 columns and single quotes. Run `ruff check` and `ruff format` on changed Python files before submitting.

## Testing Guidelines

Run `python -m pytest tests/ -v --tb=short` to match CI, which tests Python 3.9 through 3.15 on Linux and Python 3.13 on macOS and Windows. For focused CLI checks, run `python -m pytest tests/test_cli.py`.

Name files `test_*.py`, classes `Test*`, and functions `test_*`. Mock external services for deterministic tests. When changing shared CLI behavior, check `vulndex scan` and `cve-scanner` against the same fixture. Add regression tests for bug fixes. CI enforces no minimum coverage percentage.

## Commits and Pull Requests

Use a short, imperative subject describing one change. Recent history includes plain subjects and optional `feat:`, `fix:`, and `chore:` prefixes.

In pull requests, explain the change, link relevant issues, and list the checks you ran. Include before-and-after output when CLI behavior or report formats change.
