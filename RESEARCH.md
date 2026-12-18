# Research: the FastAPI / OpenAPI quality-tooling landscape

*Research date: 2026-12-17. All version numbers and dates below were read from
primary sources on that day (PyPI JSON API, GitHub REST API, upstream source
code and release notes) unless marked **[unverified]**.*

This document justifies what FastAPI Quality Gate (FQG) builds, what it
deliberately does **not** build, and why.

---

## 1. State of the ecosystem

### 1.1 FastAPI, Starlette, Pydantic (verified)

| Project | Latest release | Date | `requires-python` | Notes |
|---|---|---|---|---|
| FastAPI | 0.168.3 | 2026-12-17 | `>=3.11` | requires `starlette>=1.6.0`, `pydantic>=2.9.0`. Pre-1.0 versioning; about 10 releases between 0.163.2 (2026-11-17) and 0.168.3 (2026-12-17). |
| Starlette | 1.10.0 | 2026-10-24 | `>=3.11` | Reached 1.x; `Middleware` exposes `.cls`, `.args`, `.kwargs`. |
| Pydantic | 2.14.4 | 2026-11-19 | `>=3.10` | v1 support has been removed from recent FastAPI. |
| PyYAML | 6.0.5 | 2026-12-15 | `>=3.10` | No runtime dependencies. |

Consequences for FQG:

* FastAPI itself now needs Python 3.11+, so FQG targets `>=3.11`
  (also gives us stdlib `tomllib`). Python 3.10 reached end-of-life in
  October 2026.
* FastAPI releases roughly twice a week and is pre-1.0. FQG must therefore
  depend only on **stable public surface**: `app.openapi()`, `app.routes`,
  `app.user_middleware`, `app.debug`. No private modules.
* FastAPI 0.168.x emits **OpenAPI 3.1.0** documents by default (older versions
  emitted 3.0.x; `app.openapi_version` is public). FQG must handle 3.0 and 3.1
  semantics (`nullable` vs `type: [.., "null"]`, `anyOf` with `{"type": "null"}`).
* OpenAPI 3.2 exists (Redocly CLI ships 3.2 rulesets). FQG v0.1 targets 3.0.x
  and 3.1.x and reports an INFO notice for other minor versions rather than
  silently mis-analysing them.

### 1.2 What FastAPI already does natively (verified in source, 0.168.3)

* **Duplicate operation IDs**: `fastapi/openapi/utils.py` emits a Python
  `warnings.warn("Duplicate Operation ID ...")` while building the schema. It
  is a runtime warning, not a CI-gating check, and it disappears if nobody
  calls `app.openapi()` with warnings visible.
* **Auto-generated operation IDs**: `fastapi.utils.generate_unique_id` builds
  `f"{route.name}{route.path_format}"`, replaces `\W` with `_` and appends the
  HTTP method. The ID therefore changes whenever a handler function is renamed
  or a path is edited. Client SDK generators use `operationId` as the method
  name, so a harmless-looking refactor becomes a breaking SDK change. **Nothing
  in the ecosystem flags this.**
* **Automatic `422` responses** with `HTTPValidationError` for operations that
  have parameters or bodies.
* **Security schemes** are added to the contract automatically only when a
  dependency is a `fastapi.security.*` object (`SecurityBase`). Custom auth
  implemented through a plain `Header()`/middleware is invisible in OpenAPI.
* **Starlette `CORSMiddleware`** with `allow_origins=["*"]` and
  `allow_credentials=True` reflects *any* request `Origin` together with
  `Access-Control-Allow-Credentials: true` (see `starlette/middleware/cors.py`,
  the branch `allow_all_origins and allow_credentials`). That is a real
  cross-origin credentialed-access hole, not a style issue.
* FastAPI does not ship a linter, a policy engine or a contract-diff tool.

### 1.3 What is **not** in FastAPI

* No check that a route which *looks* sensitive is actually protected.
* No contract comparison between two versions of the API.
* No CI exit codes / SARIF for any of the above.

---

## 2. Existing tools

Activity numbers come from the GitHub REST API on 2026-12-17 (`pushed_at`
within the last week for all but one project).

### 2.1 Comparison matrix

| Tool | Problem it solves | How it works | Maintenance (2026-12-17) | Overlap with FQG | Gap FQG can fill |
|---|---|---|---|---|---|
| **Ruff** 0.17.8 | Fast Python lint/format | Rust, AST-based, rule codes | Very active (52k stars, push today) | None: it analyses *source*, not the API contract | its FastAPI ruleset (verified with `ruff rule --all`) is `FAST001` redundant `response_model`, `FAST002` non-`Annotated` dependency, `FAST003` unused path parameter, all on *source*; nothing inspects the *emitted contract* |
| **mypy** 2.5.0 / **Pyright** 1.1.414 | Static typing | Type inference | Very active | None | They cannot see contract-level problems |
| **Bandit** 1.9.4 | Python security smells in source | AST visitors; SARIF output via extra | Active (8.4k stars, push 2026-12-13) | Partial concept only | Bandit has no knowledge of HTTP semantics, OpenAPI or FastAPI |
| **Spectral** 6.17.1 (npm, Node) | Generic JSON/YAML linter, OAS rulesets | JSONPath-driven rules, ruleset files in YAML/JS | Active (3.3k stars, push 2026-12-16; last release 2026-11-06) | **High** for generic OpenAPI hygiene (`operation-operationId-unique`, `path-params`, `oas3-operation-security-defined`, `operation-description`, ...) | Needs Node; no knowledge of FastAPI; has **no built-in rules** until a ruleset is configured |
| **Redocly CLI** 2.95.1 (npm) | Lint/bundle/preview OpenAPI | Built-in rules + configurable | Very active (release 2026-12-17) | **High** for style/structure lint | Same: Node, generic; no FastAPI runtime context |
| **oasdiff** v1.46.0 (Go) | Breaking-change detection between OpenAPI documents | Semantic diff, 100+ checks, `ERR`/`WARN` levels | Very active (release 2026-12-16) | **High** for contract diff - this is the reference implementation | Go binary (no Python API); not FastAPI-aware; no unified report with lint/policy findings |
| **openapi-spec-validator** 0.9.0 | Validate a document against the OpenAPI JSON Schema | `jsonschema`-based | Active (push today) | Structural validity only | Pulls `jsonschema`, `pydantic`, `pydantic-settings` and more; **FQG does not duplicate full-spec validation** and recommends it as a companion |
| **Schemathesis** 4.36.3 | Property-based *dynamic* API testing | Generates requests from the schema and calls a running service | Very active (push today, 3.9k stars) | None by design - it executes requests | Dynamic testing; FQG is static and never makes requests. They are complementary |
| **Python diff libs** (`api-schema-diff` 1.0.x, `specshift`, `SchemaWatch` 0.1.0, `openapispecdiff`) | Breaking-change detection in Python | Varies; most are small CLIs | Mixed; several are young single-maintainer projects **[maintenance not individually verified]** | Partial | Little evidence of semantic handling of `anyOf`-null, request-vs-response directionality, or security-requirement changes **[unverified: I did not audit their code]** |
| **FastAPI Guard** 8.1.2 | *Runtime* security middleware (IP filtering, rate limiting, pen-test pattern detection) | Starlette middleware; thin adapter over `guard-core` | Active (release 2026-10-17) | None - it is runtime protection | Not a static analyser; FQG may *read* a Guard middleware but never replaces it |
| **FastAPI Users** 15.0.5 | User management/auth framework | Routers + backends | Active (6.3k stars; push 2026-11-18) | None | FQG can verify that the *contract* of an auth router declares security |
| **SQLAdmin** 0.34.0 | Admin UI for SQLAlchemy | Starlette sub-app | Active | None | N/A |
| **prometheus-fastapi-instrumentator** 8.1.1 | Prometheus metrics middleware | Starlette middleware | Active | None | N/A |

### 2.2 What each reference tool teaches us

* **Spectral and Redocly** are *style and structure* linters. They are mature
  and configurable. We will **not** try to reproduce their 50–60 generic rules.
  We implement only the rules where (a) FastAPI context improves precision, or
  (b) the rule is a prerequisite for FQG's own security/contract analysis.
* **oasdiff** sets the bar for contract diffing. Its design (separate `ERR`/
  `WARN` levels, request vs. response directionality, an explicit list of
  checks) is the model FQG follows. FQG cannot beat it on breadth. FQG's
  angle is *integration*: a pure-Python library with typed API, one report
  model shared with lint findings, SARIF, and FastAPI-specific noise handling
  (`422`, `anyOf`-null, auto-generated operation IDs).
* **Schemathesis** covers the *dynamic* side. FQG stays static, requires no
  running server, and sends no network traffic.
* **openapi-spec-validator** covers full-schema validity. FQG performs only
  the minimum structural checks needed for its analyses to be trustworthy and
  documents that it is not a replacement.

### 2.3 Limitations I could **not** verify

* Whether the Python diff libraries listed in 2.1 handle `anyOf`/`oneOf`
  branch matching. I only read their PyPI summaries; I did not read source.
  I therefore make **no claim** about their quality. FQG's justification for
  writing its own diff engine is that it must share the Finding/Report model,
  be dependency-light, and be FastAPI-aware, not that others are bad.
* oasdiff's exact classification of every change type. I did not read its
  source; FQG's classification is derived from first principles (documented in
  `docs/contract-diff.md`) and I only use oasdiff as a conceptual reference.
* The star counts / activity above are snapshots, not quality measurements.
* PyPI download statistics were not collected.

---

## 3. Package-name availability (verified 2026-12-17)

| Name | PyPI status |
|---|---|
| `fastapi-quality-gate` | **404 - available** |
| `fastapi_quality_gate` (normalised to the same project) | available |
| `fqg` | **taken** - unrelated project ("Function Quest Game", v0.4.1, 2026-05-20) |

Decisions:

* Distribution name: `fastapi-quality-gate`. Import name: `fastapi_quality_gate`.
* Console script `fqg` is used. I downloaded the unrelated `fqg` 0.4.1 wheel
  and inspected it **without executing it**: it declares **no** console
  script and its import package is `fqg`, so there is no collision with our
  script or import name. (Its project name on PyPI remains theirs, so we do not
  publish as `fqg`.)
* Name availability can change before publication; re-check immediately before
  the first upload (see `docs/releasing.md`).

---

## 4. Problems identified in current practice

1. **Generic linters cannot see FastAPI semantics.** They cannot tell an
   auto-generated `operationId` (unstable) from a hand-written one (stable),
   cannot tell the automatic `422` from a documented error contract, and cannot
   see `include_in_schema=False` routes, `debug=True`, or CORS settings.
2. **Runtime-only warnings.** FastAPI's duplicate-operation-ID check is a
   `warnings.warn`; nothing fails CI.
3. **Contract drift is detected too late.** Teams discover breaking changes
   from client SDK failures. The diff tools exist, but they are Go/Node
   binaries and do not understand FastAPI/Pydantic output idioms.
4. **Security checks are either runtime (Guard) or dynamic (Schemathesis).**
   There is no static *policy* layer: "every mutating endpoint must declare
   security unless allow-listed", "response schemas must not expose
   `hashed_password`".
5. **Findings are conflated.** Tools mix "this is wrong" with "this violates our
   style" and "this might be wrong". Reviewers need the distinction, especially
   for security (see §6).

---

## 5. Differentiation and recommendation

### 5.1 What FQG will do (MVP, v0.1)

1. **FastAPI-aware contract governance (primary differentiator).**
   Semantic OpenAPI comparison with request/response directionality,
   `anyOf`-null normalisation, effective-security computation (global vs.
   operation override), `$ref` cycle safety, and three classes:
   *breaking / potentially breaking / non-breaking*. Anything undecidable is
   *potentially breaking*, never silently safe.
2. **FastAPI-aware quality and security-policy rules**, with a small, precise
   catalogue (≈20 rules) instead of re-implementing Spectral:
   * `unstable-operation-id` (auto-generated IDs that change on rename)
   * `duplicate-operation-id`, `ambiguous-path-templates` (shadowed routes),
     `path-parameter-mismatch`, `unresolved-ref`
   * `sensitive-schema-fields` with **request vs. response reachability**
     (a `password` field in a *request* body is expected; `hashed_password`
     reachable from a *response* is not)
   * `unauthenticated-operation` driven by an explicit, user-configured policy
     (`require-security`, `public-operations`), reported as a *policy
     violation* when configured and as *unverifiable* when only a heuristic
   * App-aware rules that **cannot exist** on a bare JSON file:
     `route-not-in-schema`, `permissive-cors`, `debug-enabled`
3. **One honest report model.** Every finding is tagged with a *kind*:
   `defect` (provable), `policy-violation` (user policy), `warning`,
   `recommendation`, `unverifiable`. Text, JSON (with a published JSON Schema)
   and SARIF 2.1.0 are rendered from the same model. Justified suppressions are
   kept in the report instead of disappearing.
4. **Source mapping.** Findings carry file/line for OpenAPI files, and, in
   `--app` mode, the file/line of the *handler function* that produced the
   operation (via `inspect`, after import). That is what makes SARIF/GitHub
   annotations land on code a FastAPI developer actually edits.
5. **Safe by default.** Static analysis of documents; never follows external
   `$ref`; bounded input size; YAML alias-bomb and duplicate-key protection;
   no network; terminal-escape sanitising in text output.

### 5.2 What FQG will **not** do

| Idea | Decision | Why |
|---|---|---|
| Re-implement the ~60 generic rules of Spectral/Redocly (contact, license, tag ordering, ...) | **No** | Well solved; zero FastAPI-specific value. Documented as "run Spectral/Redocly in addition". |
| Full OpenAPI JSON-Schema validation | **No** | `openapi-spec-validator` does it well. We only do the minimum structural checks our analyses need. |
| Dynamic testing / fuzzing | **No** | Schemathesis. Violates "no requests by default". |
| Runtime protection (rate limits, IP bans, WAF) | **No** | FastAPI Guard. Out of scope. |
| Python source linting / type checking | **No** | Ruff, mypy, Pyright, Bandit. |
| Declaring an API "secure" | **Never** | Declared OpenAPI security is a *claim*, not proof of enforcement. Reports carry that disclaimer. |
| Declaring a route "vulnerable" for lacking OAuth2 | **Never** | Missing declaration is `unverifiable` unless the user configured a policy. |
| Treating "no `response_model`" as an error | **No** | The rule fires only when a success response has an empty schema, is a recommendation, and is excludable. |
| Auto-loading third-party plugins via entry points | **No** | Supply-chain risk. Custom rules are registered explicitly in Python. |
| Fetching remote OpenAPI documents | **No (v0.1)** | Requires explicit opt-in design; roadmap. |
| Auto-fixing files | **No** | Tool never modifies user files. |

### 5.3 Technical recommendation

* **Python `>=3.11`**, `src` layout, `hatchling` build backend.
* **One runtime dependency: PyYAML** (YAML is the second most common OpenAPI
  serialisation; `PyYAML` has no transitive dependencies). CLI uses `argparse`
  (no Click/Typer/Rich), config uses stdlib `tomllib`, models are frozen
  dataclasses (no Pydantic), JSON Schema validation of our own report is a
  **dev-only** dependency (`jsonschema`).
* **FastAPI is an optional extra** (`fastapi-quality-gate[fastapi]`), required
  only for `--app`; the `--app` path uses only public attributes
  (`openapi()`, `routes`, `user_middleware`, `debug`).
* Rules are classes implementing an abstract base with explicit metadata and
  a pure `check(context)` method; the registry is explicit; no dynamic
  loading.
* Compatibility is claimed **only for versions actually executed** (matrix in
  `docs/compatibility.md`, backed by runs documented there).

### 5.4 Risks

* FastAPI churn (~2 releases/week) - mitigated by public-API-only integration
  plus a CI job against the latest FastAPI.
* Diff correctness is the hard part; mitigated by directional semantics, a
  conservative "potentially breaking" default, and a large table-driven test
  suite.
* Risk of false positives eroding trust - mitigated by severity discipline
  (no `CRITICAL` by default), the *kind* taxonomy, and per-rule configuration.

---

## 6. Finding kinds (the honesty model)

| Kind | Meaning | Example |
|---|---|---|
| `defect` | Provable from the artefact alone (violates the OpenAPI spec or contradicts itself) | `duplicate-operation-id`, `unresolved-ref` |
| `policy-violation` | Violates a policy **the user configured** | operation outside `public-operations` has no security |
| `warning` | Likely problem; context may justify it | `permissive-cors` with wildcard origin, no credentials |
| `recommendation` | Improves quality; not wrong | `missing-description` |
| `unverifiable` | Cannot be proven or disproven statically | contract declares no auth on a `DELETE`; enforcement may live in a gateway |

`CRITICAL` is reserved for findings with decisive evidence. No built-in rule
defaults to `CRITICAL` in v0.1; users may raise severities in configuration.

---

## 7. Sources consulted

Primary sources (accessed 2026-12-17):

* PyPI JSON API: `fastapi`, `starlette`, `pydantic`, `pyyaml`, `schemathesis`,
  `openapi-spec-validator`, `openapi-core`, `fastapi-guard`, `fastapi-users`,
  `sqladmin`, `prometheus-fastapi-instrumentator`, `bandit`, `ruff`, `mypy`,
  `pyright`, `jsonschema`, `referencing`, `prance`, `openapi-pydantic`,
  `click`, `typer`, `fqg` (`https://pypi.org/pypi/<name>/json`).
* GitHub REST API repository and release metadata for `fastapi/fastapi`,
  `pydantic/pydantic`, `schemathesis/schemathesis`, `stoplightio/spectral`,
  `Redocly/redocly-cli`, `oasdiff/oasdiff`, `python-openapi/openapi-spec-validator`,
  `fastapi-users/fastapi-users`, `trallnag/prometheus-fastapi-instrumentator`,
  `PyCQA/bandit`, `astral-sh/ruff`, `python/mypy`, `microsoft/pyright`.
  (`encode/starlette`, `rennf93/fastapi-guard` and `aminalaee/sqladmin`
  returned HTTP 301 redirects, so activity numbers for those come from PyPI
  only.)
* FastAPI release notes:
  <https://github.com/fastapi/fastapi/blob/master/docs/en/docs/release-notes.md>
* FastAPI source (installed 0.168.3): `fastapi/utils.py`,
  `fastapi/openapi/utils.py`, `fastapi/applications.py`.
* Starlette source (installed 1.10.0): `starlette/middleware/__init__.py`,
  `starlette/middleware/cors.py`.
* Spectral OpenAPI rules reference:
  <https://github.com/stoplightio/spectral/blob/develop/docs/reference/openapi-rules.md>
* Redocly CLI built-in rules / rulesets:
  <https://redocly.com/docs/cli/rules/built-in-rules>,
  <https://redocly.com/docs/cli/rules/ruleset-templates>
* oasdiff: <https://github.com/oasdiff/oasdiff> (README / breaking-changes docs
  via search results; source not read)
* Schemathesis: <https://pypi.org/project/schemathesis/>,
  <https://github.com/schemathesis/schemathesis>
* FastAPI Guard: <https://pypi.org/project/fastapi-guard/>,
  <https://rennf93.github.io/fastapi-guard/latest/>
* OpenAPI Specification (3.0.3 / 3.1.x): <https://spec.openapis.org/oas/>
* SARIF 2.1.0 (OASIS): <https://docs.oasis-open.org/sarif/sarif/v2.1.0/>

Search-engine results used only for discovery (not as evidence): web search for
FastAPI release notes returned stale information (it reported 0.163.1 while
PyPI/GitHub showed 0.168.3), which is why version facts above come from PyPI
and the upstream repository, not from search snippets.
