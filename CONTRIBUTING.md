# Contributing

Thanks for helping. This project values correctness and honesty over feature count.

## Set up

```powershell
python -m venv .venv
.venv\Scripts\python.exe -m pip install -e ".[dev]"
```

## Before you open a pull request

```powershell
python -m ruff check .
python -m ruff format --check .
python -m mypy
python -m pytest
python scripts/generate_rule_docs.py --check     # run without --check to regenerate docs/rules.md
```

All must pass. CI runs the same on Python 3.11-3.14 and Linux/Windows/macOS.

## Ground rules

* **Every bug fix ships with a regression test** that fails without the fix.
* **No network access, no executing analysed content, no writes outside `-o`.** See [SECURITY.md](SECURITY.md).
* **Finding kinds are a promise.** Use `defect` only when the document or application object *proves* the
  problem. If it depends on intent, use `warning`/`recommendation`/`unverifiable`/`policy-violation`. Never
  make a rule claim an API is "secure".
* **Do not guess.** If a contract change's impact cannot be determined statically, classify it as
  potentially breaking and say why in `explanation`.
* **No claims without measurements** (performance, compatibility). Add the command that reproduces them.
* Keep the core small; dependencies are a cost. The only runtime dependency is PyYAML.

## Adding a rule

1. Create a `Rule` subclass in `src/fastapi_quality_gate/rules/` with a complete `RuleMeta`
   (id `FQGnnn` in the right band, kebab-case slug, name, description, severity, kind,
   explanation, suggestion, scope, options).
2. Register the class in `BUILTIN_RULE_CLASSES` (`rules/__init__.py`).
3. Test: a document that triggers it, one that must not, the severity/kind, the location, each option, and
   its disabled state.
4. `python scripts/generate_rule_docs.py` and commit `docs/rules.md`.
5. Add a line to `CHANGELOG.md`.

Id bands: `FQG0xx` structure, `FQG1xx` quality, `FQG2xx` security, `FQG3xx` contract changes. Ids and slugs
are never reused or renumbered.

## Adding a contract-change type

Add an entry to `contract/catalog.py`, emit it from `contract/diff.py` or `contract/schema_diff.py`, and add
table-driven cases for both the request and the response direction in `tests/unit/test_contract_diff.py`.

## Style

`ruff` (line length 120), `mypy --strict`, Google-style docstrings on public API, type hints everywhere.

## Releases

Maintainers only; see [docs/releasing.md](docs/releasing.md).
