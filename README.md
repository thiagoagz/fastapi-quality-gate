<div align="right">

**English** · [Português (Brasil)](README.pt-BR.md)

</div>

# FastAPI Quality Gate

**The quality control layer for FastAPI.**

[![CI](https://github.com/thiagoagz/fastapi-quality-gate/actions/workflows/ci.yml/badge.svg)](https://github.com/thiagoagz/fastapi-quality-gate/actions/workflows/ci.yml)
![Python 3.11+](https://img.shields.io/badge/python-3.11%2B-blue)
![License: MIT](https://img.shields.io/badge/license-MIT-green)
![Status: alpha](https://img.shields.io/badge/status-alpha-orange)
![Types: mypy strict](https://img.shields.io/badge/types-mypy%20strict-informational)

FastAPI Quality Gate (`fqg`) analyses the OpenAPI contract of a FastAPI application, checks the
security *declared* in it against policies you define, and compares two versions of a contract to
tell you which changes break clients. It is a complement to FastAPI: it never changes how your
application behaves, adds no middleware and no runtime dependency to your service.

> **Status: 0.1.0, not yet published.** Everything below works from a local checkout; nothing has
> been uploaded to PyPI. See [Install](#install) and [docs/releasing.md](docs/releasing.md).

## What it does

| Area | What you get |
|---|---|
| **A. API quality** | Duplicate `operationId`s, ambiguous or shadowed routes, path-parameter mismatches, request bodies on `GET`, inconsistent schemas, missing response schemas, hidden routes, mounted sub-apps that cannot be analysed. A route without `response_model` is **not** treated as an error. |
| **B. Declarative security policy** | Undefined security schemes, operations that violate *your* `require-security` policy, credential-like fields in responses, secrets in query strings, cleartext `http://` servers, wildcard CORS with credentials, `debug=True`. Findings are labelled `defect`, `policy-violation`, `warning`, `recommendation` or `unverifiable`. |
| **C. Contract governance** | A semantic OpenAPI diff with three classes - **breaking**, **potentially breaking**, **non-breaking** - direction-aware (a request may only widen, a response may only narrow). When the impact cannot be determined statically the change is *potentially breaking*. |

25 rules and 42 contract-change types, each with a stable id (`FQG101`), a stable slug, severity,
evidence, location, explanation and fix suggestion - see [docs/rules.md](docs/rules.md).

### What it deliberately does not do

* It does **not** tell you an API is "secure" or "vulnerable". A declared OAuth2 scheme is a claim
  in a document, not proof that the server enforces it. FQG reports what the contract and the
  application object declare. It does not replace a penetration test or a security review.
* It does not run your API, send requests, or follow external `$ref`s. No network access, ever.
* It does not modify your files.

## Install

From a checkout (Python 3.11+):

```powershell
python -m venv .venv
.venv\Scripts\python.exe -m pip install .            # runtime: PyYAML only
.venv\Scripts\python.exe -m pip install ".[dev]"     # + test, lint and type-check tools
```

On Linux/macOS use `.venv/bin/python`. The `fastapi` extra only records the minimum FastAPI version
for `--app` mode; FQG imports *your* environment's FastAPI and never pins it.

## Quick start

```powershell
# 1. Analyse an exported OpenAPI document (JSON or YAML). Nothing is imported or executed.
fqg check --openapi openapi.json

# 2. Analyse a running-code view of the app (richer: handler file/line, CORS, hidden routes).
#    WARNING: this imports your module, which executes its top-level code.
fqg check --app mypackage.main:app

# 3. Compare two contracts; fail on breaking changes.
fqg compare --base released/openapi.json --target openapi.json

# 4. Machine-readable output
fqg check --openapi openapi.json --format json  -o fqg-report.json
fqg check --openapi openapi.json --format sarif -o fqg.sarif
```

Real output (from the "messy" test application, trimmed):

```text
FastAPI Quality Gate 0.1.0 - analysis
Target: messy_app:app (OpenAPI 3.1.0)

HIGH     FQG113 shadowed-route [defect]
    tests\fixtures\apps\messy_app.py:37  GET /items/me
    GET /items/me is unreachable: /items/{item_id} (messy_app.read_item) is registered first and matches it.
    fix: Register the static route before the parametrised one, or give the parameter a converter such as {id:int}.

HIGH     FQG207 permissive-cors [warning]
    CORS trusts every origin with allow_credentials=True: any website can make credentialed cross-origin requests and read the responses.
    fix: List the exact trusted origins in allow_origins and keep allow_credentials=True only if needed.
...
Gate: FAILED - 7 finding(s) at or above HIGH (fail-on = high).
```

### Exit codes

| Code | Meaning |
|---|---|
| `0` | Analysis finished; no finding at or above the `fail-on` severity. |
| `1` | Analysis finished; at least one finding at or above `fail-on` (default `high`). |
| `2` | Error: bad input, bad configuration, import failure or internal error. |

`--fail-on none` never fails on findings (errors still exit `2`).

## Use as a library

```python
from fastapi_quality_gate import QualityGate, Severity

gate = QualityGate()
report = gate.analyze_openapi("openapi.json")
for finding in report.findings:
    print(finding.severity.name, finding.rule_id, finding.message)

changes = gate.compare("released.json", "openapi.json")
raise SystemExit(changes.exit_code(Severity.HIGH))
```

Custom rules are registered explicitly (`QualityGate(extra_rules=[...])`); nothing is discovered or
loaded automatically. See [examples/custom_rule.py](examples/custom_rule.py).

## Configuration

`[tool.fqg]` in `pyproject.toml` (or a standalone TOML file with the same keys at top level):

```toml
[tool.fqg]
fail-on = "high"

[tool.fqg.policies]
require-security = "mutating"                 # off | mutating | all
public-operations = ["POST /token"]

[tool.fqg.rules]
missing-summary = true                        # turn an off-by-default rule on
[tool.fqg.rules.permissive-cors]
severity = "critical"                         # re-grade a rule

[[tool.fqg.exclude]]                          # justified suppression: the reason is mandatory
rule = "route-not-in-schema"
path = "/metrics"
reason = "Prometheus endpoint, intentionally not in the contract."
```

Invalid configuration is an error (exit `2`) with the file, key and a suggestion - never silently
ignored. Full reference: [docs/configuration.md](docs/configuration.md).

## Documentation

| | |
|---|---|
| [docs/cli.md](docs/cli.md) | Every command and flag |
| [docs/configuration.md](docs/configuration.md) | `[tool.fqg]` reference |
| [docs/rules.md](docs/rules.md) | All rules (generated from the code) |
| [docs/contract-diff.md](docs/contract-diff.md) | How changes are classified |
| [docs/ci.md](docs/ci.md) | GitHub Actions, GitLab CI, Docker, pre-commit |
| [docs/reports.md](docs/reports.md) | Text, JSON (schema) and SARIF output |
| [docs/compatibility.md](docs/compatibility.md) | What was actually tested |
| [docs/BENCHMARKS.md](docs/BENCHMARKS.md) | Measured scaling |
| [ARCHITECTURE.md](ARCHITECTURE.md) · [RESEARCH.md](RESEARCH.md) · [SECURITY.md](SECURITY.md) · [CONTRIBUTING.md](CONTRIBUTING.md) · [CHANGELOG.md](CHANGELOG.md) | Project docs |

## Known limitations

See [docs/limitations.md](docs/limitations.md). In short: static analysis of a contract cannot see
authorisation logic written in code; only OpenAPI 3.0.x/3.1.x are analysed; `$ref`s must be local
(`#/...`); `--app` mode executes your import.

## License

MIT - see [LICENSE](LICENSE).
