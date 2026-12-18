# Known limitations

These are properties of the approach or of this release, stated so that nobody has to discover them.

## What static contract analysis cannot know

* **Enforcement.** A `security` requirement in OpenAPI is documentation. FQG cannot tell whether the
  server checks the token, validates its scopes or enforces object-level permissions. A custom
  dependency that reads a plain `Header()` and rejects requests is invisible to the contract, so
  `unauthenticated-operation` can report a *policy violation* for an endpoint that is in fact
  protected. That is why the finding kind is `policy-violation` (your policy) or `unverifiable`, never
  `defect`.
* **Business impact of a contract change.** Whether a removed enum value, a looser response
  constraint or a changed default hurts a given client depends on that client. FQG classifies such
  changes as *potentially breaking* rather than guessing.
* **Runtime behaviour.** Nothing is executed against a live server. Schemathesis-style fuzzing and
  penetration testing are different tools with a different purpose.

## Scope of this release

* OpenAPI **3.0.x and 3.1.x** only. Swagger 2.0 and 3.2 documents produce an
  `unsupported-openapi-version` finding (HIGH, so a CI gate cannot pass silently on a document that
  was never analysed) and the other rules are skipped.
* **Local `$ref`s only** (`#/...`). External references are reported by `external-ref-not-followed`
  and never fetched. Bundle the document first (for example with `redocly bundle`).
* **Input size** is capped (default 10 MiB, `max-input-bytes`). Nesting is capped at depth 100 and
  YAML alias expansion is bounded.
* **YAML is slow** because PyYAML's pure-Python loader is used on purpose (the C loader is not
  guaranteed to be installed and its strictness differs). See [BENCHMARKS.md](BENCHMARKS.md): YAML
  analysis is roughly 8x slower than JSON for the same document.
* **Mounted sub-applications** (`app.mount(...)`) and plain Starlette routes are *reported* but not
  analysed; analyse the sub-application separately.
* **`--app` executes code.** Importing `module:app` runs that module's top-level code, with the
  permissions of the current user. There is no sandbox and none is pretended. Prefer
  `fastapi`'s own `app.openapi()` exported to a file, then `--openapi`.
* **Handler locations** (`file:line`) are only available with `--app`. For documents the location is
  the line in the JSON/YAML file (best effort; deeply nested pointers fall back to the nearest
  ancestor).
* **Python versions.** The package declares Python >= 3.11. Locally it has been executed on
  **3.14.7 only**; the CI workflow covers 3.11-3.14 on three operating systems but has not been run.
  See [compatibility.md](compatibility.md).
* **Sensitive-field detection** (`sensitive-schema-fields`) is name-based and therefore heuristic
  (it ignores flag-like names such as `has_password`). It reports a *warning*, never a defect.
* **Windows/PowerShell** was the development platform; the code is platform-neutral but Linux and
  macOS runs are only configured in CI, not executed here.
