# Architecture

FQG is a small pipeline with one rule: **analysis never executes or fetches anything it was not
explicitly told to import**.

```text
 openapi.json/yaml ──► document.py ─┐
                                    ├─► OpenAPIDocument ─► engine ─► rules ─► Finding ─► Report ─► text/json/sarif
 module:app ──► integrations/fastapi.py ─► (schema, AppInfo) ─┘            ▲
                                                                  config.py (pyproject.toml)
 two documents ─► contract/diff.py + schema_diff.py ─────────────────────► Finding (kind=change)
```

## Layout (`src/fastapi_quality_gate`)

| Module | Responsibility |
|---|---|
| `models.py` | Frozen dataclasses and enums: `Severity`, `FindingKind`, `Category`, `ChangeClass`, `RuleMeta`, `Finding`, `Report`... No behaviour beyond counting and exit-code logic. |
| `document.py` | Safe loading (size cap, strict JSON/YAML, depth and expansion limits) and `OpenAPIDocument`: local `$ref` resolution, operations, parameters, security accessors. |
| `sourcemap.py` | Maps JSON Pointers to `line:column` in the original JSON/YAML text. |
| `config.py` | Parses and validates `[tool.fqg]`; produces an immutable `Config`. |
| `context.py` | `AnalysisContext`: what a rule may see (document, config, optional `AppInfo`) and the only way to build a `Finding` (applies severity overrides and locations). |
| `rules/` | `base.Rule` and the built-in rules, grouped by `structure`, `quality`, `security`, `app`. `rules/__init__.py` is the registry and checks id/slug uniqueness. |
| `contract/` | `catalog.py` (change types as `RuleMeta`), `schema_diff.py` (direction-aware schema comparison), `diff.py` (operations, parameters, bodies, responses, security). |
| `engine.py` | `QualityGate`: orchestrates loading, rule execution, suppression, filtering and sorting. The public programmatic API. |
| `integrations/fastapi.py` | The **only** module that imports user code: `load_app`, `inspect_app` (routes, CORS, `debug`, handler locations). |
| `reports/` | Renderers; JSON has a shipped JSON Schema. |
| `cli.py` | `argparse` front end; maps errors to exit code 2. |

## Principles

* **Three independent inputs, one finding model.** Rules, contract changes and app inspection all
  produce `Finding`s with the same fields, so reports, configuration, suppression and SARIF work
  identically for all of them.
* **Rules are data plus a pure function.** `RuleMeta` (id, slug, severity, kind, explanation, fix,
  options) is the single source of truth for `fqg rules`, `fqg explain`, SARIF rule descriptors and
  `docs/rules.md` (generated; a test fails if it drifts). A rule never mutates the document, does no I/O and
  never imports the app.
* **Adding a rule needs no core change**: subclass `Rule`, give it a `RuleMeta`, add it to
  `BUILTIN_RULE_CLASSES` (built-in) or pass it to `QualityGate(extra_rules=[...])` (yours). There is
  deliberately **no plugin discovery**: no entry points, no environment variables, no directory scans.
* **Honest finding kinds.** `defect` is reserved for what the artefact itself proves; anything that depends
  on intent or on code FQG cannot see is `warning`, `policy-violation`, `recommendation` or
  `unverifiable`. `CRITICAL` is never a default severity.
* **Fail closed on input, fail loudly on bugs.** Invalid input -> `InputError` -> exit 2. A crashing rule
  raises `RuleExecutionError` naming the rule id (it is never swallowed into a clean report). Unknown
  exceptions -> exit 2, never exit 1, because 1 means "your API has problems".
* **Determinism.** Findings are sorted by (severity, rule, path, method, pointer, message); fingerprints
  are content hashes; the clock is injectable.
* **Direction-aware diff.** Schemas are compared with a `Role` (REQUEST must only widen, RESPONSE must
  only narrow) after normalising `nullable`/`anyOf-null`/`type: [x, null]` and flattening `allOf`.
  Results are cached per (base pointer, target pointer, role) with a co-inductive cycle guard so
  recursive schemas terminate.

## Security boundaries

| Boundary | Mechanism |
|---|---|
| File size | Bounded read (`max-input-bytes`), checked while reading. |
| Hostile JSON/YAML | Duplicate keys, `NaN`/`Infinity`, YAML tags other than the safe set and recursion are rejected; `check_tree` enforces depth <= 100 and an expansion budget (YAML alias bombs). |
| Network | None. URLs are refused as inputs; external `$ref`s are reported (`FQG004`) and never followed. A test replaces the socket functions and fails if anything connects. |
| File writes | Only `-o FILE`, never over an input. |
| Terminal output | Control and bidi characters from the document are escaped in text reports. |
| Secrets | Credentials embedded in URLs are redacted; example/default values are never echoed. |
| User code | Only `--app`/`load_app` import code, after a stderr notice; documented as unsandboxed. |

## Testing strategy

`tests/unit` (document, config, rules, diff, engine), `tests/integration` (real FastAPI apps - clean, messy,
mounted - and the shipped examples), `tests/cli`, `tests/reports` (JSON Schema + optional OASIS SARIF
validation), `tests/security` (hostile input, no network). Every bug found during development has a
regression test next to the area it belongs to (INFO-severity falsy bug, URL path collapsing, URL credential leak,
optional-authentication handling, mixed path separators, old-Starlette CORS behaviour).
