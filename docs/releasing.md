# Releasing (maintainers)

**Nothing in this repository publishes automatically.** No tag, push or merge triggers a release;
`.github/workflows/release.yml` only runs when a maintainer starts it by hand. Do not publish
without the owners' explicit decision.

## Before the first release

1. **Re-check the name.** On 2026-12-17 `fastapi-quality-gate` and `fastapi_quality_gate` were
   *not* registered on PyPI (HTTP 404 from `https://pypi.org/pypi/<name>/json`). Names can be
   taken at any time: check again immediately before publishing. The short name `fqg` **is taken**
   on PyPI by an unrelated project; it is only the console script here (the script name does not
   collide, but `pip install fqg` would install something else - never document that command).
2. Create the project on **TestPyPI** and on PyPI and configure *trusted publishing* (pypi.org ->
   project -> Publishing -> add a GitHub publisher: owner, repository, workflow `release.yml`,
   environment `testpypi` / `pypi`). No API token is needed or stored.
3. Create the `testpypi` and `pypi` environments in the GitHub repository and require reviewers on
   `pypi`.
4. Create the GitHub repository `thiagoagz/fastapi-quality-gate` (the `[project.urls]` in `pyproject.toml`
   already point there) and enable private vulnerability reporting (Settings -> Code security), which
   `SECURITY.md` relies on. If the repository ends up elsewhere, update both files.

## Release checklist

```powershell
# 1. version and changelog
#    edit src/fastapi_quality_gate/_version.py and CHANGELOG.md
# 2. everything green
python -m ruff check . ; python -m ruff format --check . ; python -m mypy ; python -m pytest
python scripts/generate_rule_docs.py --check
# 3. build and check the artefacts
python -m build
python -m twine check --strict dist/*
# 4. smoke-test the wheel in a clean environment
python -m venv "$env:TEMP\fqg-smoke" ; & "$env:TEMP\fqg-smoke\Scripts\python.exe" -m pip install (Get-ChildItem dist\*.whl).FullName
& "$env:TEMP\fqg-smoke\Scripts\fqg.exe" --version
```

5. Run the **Release** workflow with `repository = testpypi`; install from TestPyPI in a clean
   environment and run `fqg --version` and an example.
6. Run it again with `repository = pypi` (approve the environment gate), then tag `vX.Y.Z` and
   create the GitHub release notes from `CHANGELOG.md`.

Manual alternative (not recommended): `python -m twine upload dist/*` with a project-scoped API
token supplied interactively - never commit or paste a token.

## Versioning

SemVer. The JSON report's `schema_version`, rule ids/slugs and the CLI exit codes are public
interface: changing them incompatibly needs a major version. New rules may appear in minor releases;
rules that fail builds by default (severity >= HIGH) should be introduced with care and noted in
the changelog.
