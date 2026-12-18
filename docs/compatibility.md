# Compatibility - what was actually tested

Only combinations that were **executed** are listed. Everything else is unverified; "declared"
means `pyproject.toml` allows it, not that it was run.

## Executed locally (2026-12-17)

Machine: Windows 11, **CPython 3.14.7**. Each row is a fresh virtual environment created by
[scripts/compat_matrix.py](../scripts/compat_matrix.py) that installs the built package plus the
listed versions, then runs the whole test-suite (614 tests at the time, 1 skipped = the optional OASIS SARIF
schema validation, which is run separately).

| FastAPI | Starlette | Pydantic | PyYAML | Result |
|---|---|---|---|---|
| 0.115.14 | 0.46.2 | 2.14.4 | **6.0.3** (declared minimum) | 614 passed, 1 skipped |
| 0.124.4 | 0.50.0 | 2.14.4 | 6.0.5 | 614 passed, 1 skipped |
| 0.143.5 | 1.10.0 | 2.14.4 | 6.0.5 | 614 passed, 1 skipped |
| 0.168.3 (latest on the date) | 1.10.0 | 2.14.4 | 6.0.5 | 614 passed, 1 skipped |

The matrix found one real incompatibility during development: older Starlette (0.46/0.50) echoes
the request `Origin` for `allow_origins=["*"], allow_credentials=True` only when the request carries
a `Cookie` header, while Starlette 1.x always does. The `permissive-cors` explanation and its test
were corrected accordingly.

Not tested: Pydantic versions other than 2.14.4; FastAPI < 0.115 (the `fastapi` extra declares
`>=0.115`; older releases were not run); other Starlette versions than those above.

## SARIF

The SARIF output for a check report and a compare report validates against the official OASIS
`sarif-schema-2.1.0.json` (draft-04 JSON Schema, downloaded from the OASIS repository on
2026-12-17 and validated with `jsonschema`). Acceptance by GitHub code scanning was **not** tested
(it needs a GitHub repository, and nothing is pushed anywhere).

## Python

The whole suite (623 tests, 1 skipped) was executed on each of these interpreters on Windows 11, in a fresh
virtual environment with the package installed from the working tree, on 2026-12-18:

| Version | Result |
|---|---|
| 3.11.18 | 623 passed, 1 skipped |
| 3.12.16 | 623 passed, 1 skipped |
| 3.13.18 | 623 passed, 1 skipped |
| 3.14.7 | 623 passed, 1 skipped |

The first CI run on GitHub failed on 3.11 and on Windows; both were bugs in *tests* (a 3.11-only difference in
`importlib.metadata.entry_points()`, and a test that assumed where the Windows installer puts launcher scripts),
not in the library, and were fixed.

## Operating systems

Windows 11 executed. Linux and macOS are configured in CI only. Path handling uses `pathlib`;
SARIF URIs are POSIX-style on every platform.

## OpenAPI

Documents declaring `3.0.x` and `3.1.x` are analysed; others are reported and skipped. FastAPI emits
3.1.0; 3.0 documents are covered by the unit tests (`nullable` handling, `exclusiveMinimum` booleans)
but not against a large corpus of real-world 3.0 files.
