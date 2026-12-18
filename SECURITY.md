# Security policy

## Reporting a vulnerability

Please do **not** open a public issue for a security problem. Use GitHub's private vulnerability
reporting: on <https://github.com/thiagoagz/fastapi-quality-gate> open "Security" -> "Report a
vulnerability". Include the version (`fqg --version`), a minimal input, and the impact you see. We aim
to acknowledge reports within a few days; this is a volunteer project and no response-time guarantee
is made.

*(Private vulnerability reporting must be enabled in the repository settings once the repository exists.)*

## What FQG protects against

FQG reads documents that may be hostile (a pull request can change `openapi.json`). It is designed so
that analysing one cannot run code, reach the network or damage files:

* **Never executes analysed content.** JSON/YAML are parsed with a safe, strict loader; YAML tags that
  construct Python objects are rejected.
* **No network.** URLs are not accepted as inputs; external `$ref`s are reported, never fetched.
* **Bounded resources.** Maximum file size, nesting depth and YAML alias expansion; oversized or
  pathological documents fail fast with exit code 2.
* **No unintended writes.** Output goes to stdout or an explicit `-o` path, which may not be an
  analysed input or a directory.
* **No secrets in reports.** Values of examples/defaults are not echoed; credentials embedded in URLs
  are redacted.
* **Terminal safety.** Control and bidi-override characters from the document are escaped in text output.

These properties are covered by tests in `tests/security`.

## What FQG does **not** protect against

* **`--app` executes your code.** `fqg check --app pkg.module:app` imports the module, which runs its
  top-level code with your privileges (database connections, `os.system`, anything). There is no
  sandbox and none is claimed. Use it only on code you would run anyway, in a disposable environment
  for untrusted code, or export the OpenAPI document and use `--openapi`.
* **Findings are not a security verdict.** A declared scheme is not proof of enforcement; an empty
  report is not proof of safety. FQG does not replace a penetration test, a code review or a threat model.
* **Supply chain of the environment.** FQG depends on PyYAML (and, for `--app`, on your FastAPI
  environment). Keep them updated and verify what you install.

## Supported versions

Only the latest released version receives fixes.
