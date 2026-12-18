# CLI reference

The console scripts `fqg` and `fastapi-quality-gate` are identical; `python -m fastapi_quality_gate`
works too.

```text
fqg [--version] <command> [options]
```

| Command | Purpose |
|---|---|
| `check` | Analyse an OpenAPI document (`--openapi`) or a FastAPI application (`--app`). |
| `compare` | Compare two OpenAPI documents and classify every change. |
| `rules` | List all rules and contract-change types. |
| `explain RULE` | Show the documentation of one rule (id or slug). |
| `schema` | Print the JSON Schema of the JSON report. |

## Options shared by `check` and `compare`

| Option | Meaning |
|---|---|
| `--config FILE` | TOML file. A `pyproject.toml` is read from `[tool.fqg]`; any other file uses top-level keys. Default: the nearest `pyproject.toml` (searching upwards) that has `[tool.fqg]`. |
| `--no-config` | Ignore configuration files; use the defaults. |
| `--format text\|json\|sarif` | Report format (default `text`). |
| `-o, --output FILE` | Write the report to `FILE` instead of stdout. Refuses to overwrite an analysed input or a directory. |
| `--fail-on LEVEL` | Lowest severity that fails the run: `critical`, `high`, `medium`, `low`, `info`, or `none`. Overrides the configuration. |
| `--min-severity LEVEL` | Hide findings below this severity (the report says how many were hidden). |
| `--select RULES` | Comma-separated ids/slugs; run **only** these. |
| `--ignore RULES` | Comma-separated ids/slugs to disable. |
| `--color auto\|always\|never` | Colour for text output. `NO_COLOR` is honoured. |
| `-v, --verbose` | Add evidence and explanations to text output. |
| `-q, --quiet` | Suppress informational messages on stderr (including the `--app` notice). |
| `--debug` | Print a traceback for internal errors. |

## `fqg check`

Exactly one source is required:

| Option | Meaning |
|---|---|
| `--openapi FILE` | OpenAPI 3.0/3.1 document, JSON or YAML. **Never imports code.** URLs are refused. |
| `--app MODULE:ATTR` | FastAPI app, for example `package.main:app`. **Importing runs that module's top-level code.** A notice is written to stderr (silence with `-q`). |
| `--app-dir DIR` | Directory put on `sys.path` while importing (like `uvicorn --app-dir`; default: current directory). |
| `--factory` | Treat `--app` as a zero-argument factory that returns the application. |

`--app` unlocks the rules that need the application object (`route-not-in-schema`,
`mounted-app-not-analyzed`, `shadowed-route`, `permissive-cors`, `debug-enabled`) and reports the
handler's `file:line`. Without it those rules are listed under "skipped rules".

## `fqg compare`

```text
fqg compare --base OLD.json --target NEW.json [shared options]
```

`--base` is the released contract, `--target` the candidate. The default gate fails on **breaking**
changes (HIGH). `--fail-on medium` also fails on *potentially breaking* ones; `--fail-on info`
fails on any change. See [contract-diff.md](contract-diff.md).

## `fqg rules`

`fqg rules [--category structure|quality|security|contract] [--format text|json]`

## Exit codes

| Code | Meaning |
|---|---|
| 0 | Success; no finding at or above `fail-on`. |
| 1 | At least one finding at or above `fail-on`. |
| 2 | Error: unreadable/oversized/malformed input, invalid configuration or arguments, failed import, unknown rule, refusal to overwrite an input, internal error. |

Reports go to stdout (or `-o`); messages go to stderr, so `fqg ... --format json | jq` is safe.
