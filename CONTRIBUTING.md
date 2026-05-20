# Contributing to Palisade

Thanks for your interest in making Palisade better. This document covers everything you need to know to land a PR.

## Code of Conduct

This project follows the [Contributor Covenant](CODE_OF_CONDUCT.md). By participating you agree to uphold it.

## Ways to contribute

- **Bug reports** — open an issue using the template. Include OS, Python version, command, expected vs actual.
- **Feature requests** — open an issue with a concrete use case. Vague "add support for X" without a problem statement will be closed.
- **Detection rules** — propose new rules in `src/palisade/scanners/rules/`. Each rule needs a test fixture proving it triggers and a negative fixture proving it doesn't false-positive.
- **New scanners / feeds / reporters / notifiers** — see [`docs/plugin-authors.md`](docs/plugin-authors.md). External plugins are encouraged; only land it in core if it's broadly useful.
- **Documentation** — typo fixes, clarifications, missing examples.
- **Security disclosure** — see [`SECURITY.md`](SECURITY.md). Do **not** file public issues.

## Development setup

```bash
git clone https://github.com/pklooster/palisade
cd palisade
python -m venv .venv && source .venv/bin/activate
pip install -e ".[dev]"
pre-commit install   # optional but recommended

# verify
pytest -q
ruff check .
mypy src/palisade
palisade --version
```

Requires Python 3.11+ (3.12 recommended). No other system deps.

## Pull request checklist

Before opening a PR:

- [ ] Tests pass: `pytest -q`
- [ ] Lints pass: `ruff check . && ruff format --check .`
- [ ] Types pass: `mypy src/palisade`
- [ ] New code is covered by tests
- [ ] New public API has a one-line docstring
- [ ] Public behavior changes are documented in `README.md` or `docs/`
- [ ] Commit message is descriptive (we don't enforce conventional commits, but be clear)

CI will run all of the above. We squash-merge so commit history in PRs doesn't need to be pristine.

## Code style

Read [`docs/plugin-authors.md`](docs/plugin-authors.md) first — the patterns there apply to core code too.

Highlights:
- **Pydantic v2** for all data models. Frozen by default.
- **Stdlib first** — don't add a dependency for something `pathlib` / `re` / `json` / `sqlite3` already does.
- **No defensive programming inside the library** — validate at boundaries (CLI args, file I/O, network responses), trust internal call sites.
- **Scanners do NOT make network calls.** All intel goes through the `IntelLookup` interface backed by the local SQLite cache. This is a hard rule — `--offline` must remain trivial.
- **Tests use the real SQLite cache** (in a tmpdir) — no mocking the data layer. Mock only at the HTTP boundary via `pytest-httpx`.

## Adding a detection rule

```yaml
# src/palisade/scanners/rules/<scanner>.yaml
- id: dockerfile.add-from-http
  severity: medium
  description: ADD or COPY instruction fetching from a remote URL
  remediation: Pin to a hash and verify provenance, or vendor the file.
  pattern: '^(ADD|COPY)\s+https?://'
  references:
    - https://docs.docker.com/develop/develop-images/dockerfile_best-practices/
```

Then add a positive + negative fixture under `tests/fixtures/` and a test under `tests/test_<scanner>.py`.

## Adding an ecosystem (e.g., PyPI)

1. Create `src/palisade/scanners/pypi.py` implementing the `Scanner` protocol.
2. Add an entry point in `pyproject.toml` under `[project.entry-points."palisade.scanners"]`.
3. Extend `palisade.intel.normalize` to handle PyPI version ranges if not already covered (we use `packaging.specifiers`).
4. Add fixtures + tests.
5. Update `docs/roadmap.md` and `README.md` capability matrix.

## Reviewing PRs

If you have write access:
- Be kind. Assume the contributor has thought about it more than you have.
- Push back on **scope creep** and **premature abstraction**. Three similar lines beats a premature abstraction.
- Require tests for behavior changes.
- Require docs for user-visible changes.

## Licensing

By contributing, you agree your work is licensed under Apache 2.0 (the project license). No CLA required.

## Questions

Open a [Discussion](https://github.com/pklooster/palisade/discussions) or ping the maintainers in an issue.
