# Using FQG in CI/CD

Exit codes are predictable (`0` ok, `1` violations, `2` error), reports go to stdout or `-o`, and
messages to stderr. Which severities block the pipeline is your decision: `--fail-on` or
`fail-on` in `[tool.fqg]`.

## Recommended pipeline

1. **Export the contract** from your app in CI (`python -c "import json, app; print(json.dumps(app.app.openapi()))" > openapi.json`).
   That is *your* code running in *your* job, as it does when you start the app.
2. `fqg check --openapi openapi.json` - lints the document. Nothing of yours is imported by FQG.
3. `fqg compare --base <released> --target openapi.json` - fails on breaking changes.

Commit `openapi.json` (the released contract) so that the base for step 3 is `git show
origin/main:openapi.json`.

## GitHub Actions

[examples/ci/github-actions.yml](../examples/ci/github-actions.yml) runs the check, uploads SARIF to
code scanning (`github/codeql-action/upload-sarif`) and compares with the base branch on pull
requests. This repository's own CI is [.github/workflows/ci.yml](../.github/workflows/ci.yml).

## GitLab CI

[examples/ci/gitlab-ci.yml](../examples/ci/gitlab-ci.yml) - JSON report as an artifact, compare job.

## Docker

[examples/ci/Dockerfile](../examples/ci/Dockerfile) builds a minimal non-root image whose entrypoint
is `fqg`: `docker run --rm -v "$PWD:/work:ro" fqg check --openapi openapi.json`. No image is
published by this project.

## pre-commit

`.pre-commit-hooks.yaml` defines `fqg-openapi` for repositories that commit their OpenAPI document.

## Choosing thresholds

| Goal | Setting |
|---|---|
| Block only provable defects and breaking changes | `fail-on = "high"` (default) |
| Also block anything uncertain | `fail-on = "medium"` |
| Report only (never fail) while adopting | `fail-on = "none"`, then raise it |
| Make one rule release-blocking | `[tool.fqg.rules.<rule>] severity = "critical"` + `fail-on = "critical"` |
