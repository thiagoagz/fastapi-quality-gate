# Reports

Select with `--format text|json|sarif`; write to a file with `-o`.

## Text

Human-oriented, grouped by severity (`check`) or by compatibility class (`compare`). Every finding
shows the rule id and slug, its *kind*, the location (`file:line`, plus `METHOD /path`), the message
and a fix. `-v` adds evidence and the technical explanation. Control and bidirectional-override
characters that come from the analysed document are escaped, so a hostile document cannot inject
terminal escape sequences. The last two lines are a summary and the gate decision.

## JSON

A stable, documented structure; `fqg schema` prints its JSON Schema (draft 2020-12), which is also
shipped as `fastapi_quality_gate/reports/report.schema.json`.

* `schema_version` changes only on incompatible changes. Consumers must ignore unknown properties:
  minor releases may add some.
* Top level: `schema_version`, `tool`, `generated_at`, `mode` (`check`/`compare`), `target`,
  `base`, `summary`, `gate`, `findings`, `suppressed`, `rules`, `notes`, `disclaimer`.
* `summary`: `checks_performed`, `rules_executed`, `rules_skipped`, `findings_total`,
  `suppressed_total`, `filtered_below_min_severity`, `max_severity`, `by_severity`, `by_kind`,
  `by_change_class`.
* Each finding: `rule_id`, `slug`, `severity`, `kind`, `category`, `change_class`, `message`,
  `location` (`pointer`, `method`, `path`, `file`, `line`, `column`, `handler`), `evidence`,
  `explanation`, `suggestion`, `fingerprint`, `suppression`.
* `fingerprint` is a hash of rule id, location and message: stable across runs, suitable for
  baselines.

## SARIF 2.1.0

For GitHub code scanning and other SARIF consumers.

* One run, tool `fastapi-quality-gate`; every executed rule is described under `driver.rules`
  (with `help`, `defaultConfiguration` and, for security rules, a `security-severity` score).
* Levels: CRITICAL/HIGH -> `error`, MEDIUM -> `warning`, LOW/INFO -> `note`.
* `partialFingerprints["fqgFingerprint/v1"]` lets code scanning track alerts across runs.
* Artifact URIs are relative to the working directory when the file is inside it, `file:///` otherwise.
* Findings without their own location (CORS, `debug`) are attached to the analysed file or module with
  `properties.locationIsApproximate = true`.
* Findings suppressed by justified exclusions are kept with a `suppressions` entry that carries the reason.
* Contract changes carry `properties.changeClass`.

The output of this release was validated against the official OASIS `sarif-schema-2.1.0.json`
(see [compatibility.md](compatibility.md)). The schema file is not bundled; to repeat the check set
`FQG_SARIF_SCHEMA` to a local copy and run `pytest tests/reports`.

Every JSON and SARIF report states that a declared security scheme is not proof of enforcement and that
the report does not replace a penetration test.
