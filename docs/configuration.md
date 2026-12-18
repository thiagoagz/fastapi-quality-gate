# Configuration

FQG reads `[tool.fqg]` from `pyproject.toml`. It looks in the current directory and then in each
parent directory and uses the first `pyproject.toml` that contains the table. With `--config FILE`
a file that is **not** named `pyproject.toml` uses the same keys at the top level (no `[tool.fqg]`
header). `--no-config` ignores all files.

Unknown keys, wrong types and unknown rule names are **errors** (exit code 2) with the file, the
key and a "did you mean" suggestion. Precedence: command line > configuration file > defaults.

## Top-level keys

| Key | Type | Default | Meaning |
|---|---|---|---|
| `fail-on` | severity or `"none"` | `"high"` | Findings at or above this severity make the exit code `1`. |
| `min-severity` | severity | `"info"` | Hide findings below it (counted in the report). |
| `max-input-bytes` | integer | `10485760` | Refuse larger documents (checked while reading, not after). |

Severities: `critical`, `high`, `medium`, `low`, `info` (case-insensitive).

## `[tool.fqg.policies]`

| Key | Values | Meaning |
|---|---|---|
| `require-security` | `off` (default), `mutating`, `all` | Operations that must declare a `security` requirement. `mutating` = POST/PUT/PATCH/DELETE. With a policy set, a missing requirement is a **policy-violation** (HIGH). |
| `public-operations` | list of `"METHOD /path-glob"`, `"* /path-glob"` or `"/path-glob"` | Operations that are public on purpose (the method is case-insensitive; the path is a glob). |
| `allowed-methods` | list of HTTP methods | Used by `http-method-policy`. |

An empty requirement (`security: [{...}, {}]`) makes authentication *optional* and is therefore
treated as allowing anonymous access.

## `[tool.fqg.rules]`

Each key is a rule id or slug. Either a boolean or a table:

```toml
[tool.fqg.rules]
missing-summary = true            # enable an off-by-default rule
unstable-operation-id = false     # disable

[tool.fqg.rules.permissive-cors]
severity = "critical"             # re-grade (configuration beats the rule's default)
enabled = true

[tool.fqg.rules.sensitive-query-parameter]
allowed-names = ["token"]         # rule-specific options: see `fqg explain <rule>`
```

The options of each rule are listed in [rules.md](rules.md) and by `fqg explain`.
CRITICAL is never a default severity: static evidence alone rarely justifies it, so it is only
reachable through configuration.

## `[[tool.fqg.exclude]]` - justified suppressions

```toml
[[tool.fqg.exclude]]
rule = "route-not-in-schema"      # id or slug
path = "/metrics"                 # glob, optional
method = "get"                    # optional
pointer = "/paths/~1metrics/*"    # JSON Pointer glob, optional
reason = "Prometheus endpoint, intentionally not in the contract."
```

`reason` is mandatory and at least one of `path`, `method`, `pointer` is required, so a rule can
never be switched off wholesale by accident (use `[tool.fqg.rules]` for that). Suppressed findings
stay in the reports (`suppressed` in JSON, `suppressions` in SARIF, a list in text) together with
their reason and **do not** affect the exit code.

## Per-rule path options

Some rules have an `ignore-paths` option (glob list) and `sensitive-schema-fields` has `ignore`
(globs matched against `SchemaName.property`). They suit "this path is fine" for a *whole class*
of findings; prefer `[[tool.fqg.exclude]]` when you want the justification on record.
