"""Quality rules (FQG1xx) that work on any OpenAPI document."""

from __future__ import annotations

import re
from collections import defaultdict
from collections.abc import Iterator
from typing import Any

from fastapi_quality_gate.context import AnalysisContext
from fastapi_quality_gate.document import Operation, normalize_template, path_template_vars
from fastapi_quality_gate.models import Category, Finding, FindingKind, RuleMeta, Scope, Severity
from fastapi_quality_gate.rules.base import IGNORE_PATHS, Rule, matches_any
from fastapi_quality_gate.schemas import iter_schema_nodes
from fastapi_quality_gate.sourcemap import escape_token


class DuplicateOperationId(Rule):
    """Two operations share one ``operationId``."""

    meta = RuleMeta(
        id="FQG101",
        slug="duplicate-operation-id",
        name="Duplicate operation ID",
        description="operationId must be unique across the whole API.",
        category=Category.QUALITY,
        default_severity=Severity.HIGH,
        default_kind=FindingKind.DEFECT,
        explanation=(
            "The OpenAPI Specification requires operationId to be unique. Client generators use "
            "it as the method name, so duplicates produce colliding or silently dropped methods. "
            "FastAPI only emits a runtime UserWarning for this, which CI never sees."
        ),
        suggestion=(
            "Give each route a distinct name or pass operation_id=... explicitly, or supply a "
            "custom generate_unique_id_function to FastAPI()."
        ),
        scope=Scope.OPERATION,
    )

    def check(self, ctx: AnalysisContext) -> Iterator[Finding]:
        groups: dict[str, list[Operation]] = defaultdict(list)
        for op in ctx.document.operations:
            if op.operation_id is not None:
                groups[op.operation_id].append(op)
        for operation_id, ops in groups.items():
            if len(ops) < 2:
                continue
            users = [op.label for op in ops]
            for op in ops:
                yield ctx.finding(
                    self.meta,
                    f"operationId {operation_id!r} is used by {len(ops)} operations: {', '.join(users)}.",
                    location=ctx.location(op, pointer=f"{op.pointer}/operationId"),
                    evidence={"operationId": operation_id, "operations": users},
                )


class AmbiguousPathTemplates(Rule):
    """Paths that differ only in the names of their template variables."""

    meta = RuleMeta(
        id="FQG102",
        slug="ambiguous-path-templates",
        name="Ambiguous path templates",
        description="Two paths are identical once template variable names are ignored.",
        category=Category.QUALITY,
        default_severity=Severity.MEDIUM,
        default_kind=FindingKind.DEFECT,
        explanation=(
            "'/items/{id}' and '/items/{item_id}' match exactly the same URLs. The OpenAPI "
            "Specification forbids this, and in FastAPI/Starlette the route registered second "
            "can never be reached for a shared HTTP method. Severity is HIGH when a method is shared."
        ),
        suggestion="Merge the two paths or rename one so that they differ in a literal segment.",
        scope=Scope.DOCUMENT,
    )

    def check(self, ctx: AnalysisContext) -> Iterator[Finding]:
        groups: dict[str, list[str]] = defaultdict(list)
        for path in ctx.document.paths:
            groups[normalize_template(path)].append(path)
        methods_of: dict[str, set[str]] = defaultdict(set)
        for op in ctx.document.operations:
            methods_of[op.path].add(op.method)
        for paths in groups.values():
            if len(paths) < 2:
                continue
            shared = set.intersection(*(methods_of[p] for p in paths))
            severity = Severity.HIGH if shared else Severity.MEDIUM
            for path in paths:
                others = [p for p in paths if p != path]
                yield ctx.finding(
                    self.meta,
                    f"Path {path!r} is ambiguous with {', '.join(repr(p) for p in others)}.",
                    location=ctx.location(pointer=f"/paths/{escape_token(path)}", path=path),
                    evidence={"paths": paths, "shared_methods": sorted(shared)},
                    severity=severity,
                )


class PathParameterMismatch(Rule):
    """Template variables and declared path parameters disagree."""

    meta = RuleMeta(
        id="FQG103",
        slug="path-parameter-mismatch",
        name="Path parameter mismatch",
        description="Path template variables and 'in: path' parameters do not match.",
        category=Category.QUALITY,
        default_severity=Severity.HIGH,
        default_kind=FindingKind.DEFECT,
        explanation=(
            "Every {variable} in a path must be declared as a required parameter with in: path, "
            "and every in: path parameter must appear in the template. Mismatches make clients "
            "build wrong URLs or hide required inputs."
        ),
        suggestion="Declare the missing parameter, remove the stale one, or mark it required: true.",
        scope=Scope.OPERATION,
    )

    def check(self, ctx: AnalysisContext) -> Iterator[Finding]:
        doc = ctx.document
        seen_item_duplicates: set[str] = set()
        for op in doc.operations:
            template = path_template_vars(op.path)
            declared = [p for p in doc.parameters(op) if p.location == "path"]
            declared_names = {p.name for p in declared}
            for var in dict.fromkeys(template):
                if var not in declared_names:
                    yield self._f(
                        ctx,
                        op,
                        f"{op.label}: path variable '{{{var}}}' has no matching 'in: path' parameter.",
                        op.pointer,
                        {"parameter": var},
                    )
            for param in declared:
                if param.name not in template:
                    yield self._f(
                        ctx,
                        op,
                        f"{op.label}: parameter {param.name!r} is declared 'in: path' but not used in the path.",
                        param.pointer,
                        {"parameter": param.name},
                        Severity.MEDIUM,
                    )
                elif not param.required:
                    yield self._f(
                        ctx,
                        op,
                        f"{op.label}: path parameter {param.name!r} must be 'required: true'.",
                        param.pointer,
                        {"parameter": param.name},
                        Severity.MEDIUM,
                    )
            item_pointer = op.pointer.rsplit("/", 1)[0]
            lists = [(op.node.get("parameters"), f"{op.pointer}/parameters")]
            if item_pointer not in seen_item_duplicates:
                seen_item_duplicates.add(item_pointer)
                lists.append((op.path_item.get("parameters"), f"{item_pointer}/parameters"))
            for container, base in lists:
                keys: set[tuple[str | None, str | None]] = set()
                for param in doc.raw_parameters(container, base):
                    key = (param.name, param.location)
                    if key in keys:
                        yield self._f(
                            ctx,
                            op,
                            f"{op.label}: parameter {param.name!r} (in: {param.location}) is declared twice.",
                            param.pointer,
                            {"parameter": param.name},
                            Severity.MEDIUM,
                        )
                    keys.add(key)

    def _f(
        self,
        ctx: AnalysisContext,
        op: Operation,
        message: str,
        pointer: str,
        evidence: dict[str, Any],
        severity: Severity | None = None,
    ) -> Finding:
        return ctx.finding(
            self.meta, message, location=ctx.location(op, pointer=pointer), evidence=evidence, severity=severity
        )


class UnstableOperationId(Rule):
    """An auto-generated ``operationId`` that changes when code is renamed."""

    meta = RuleMeta(
        id="FQG104",
        slug="unstable-operation-id",
        name="Auto-generated operation ID",
        description="operationId follows FastAPI's default '<function><path>_<method>' pattern.",
        category=Category.QUALITY,
        default_severity=Severity.LOW,
        default_kind=FindingKind.RECOMMENDATION,
        explanation=(
            "FastAPI derives the default operationId from the handler's function name and the "
            "path. Renaming a function or editing a path therefore changes the operationId, and "
            "client SDK generators use it as the method name, turning a harmless refactor into "
            "a breaking SDK change."
        ),
        suggestion=(
            "Set operation_id=... on the route, or pass generate_unique_id_function=... to "
            "FastAPI()/APIRouter() so the ID no longer depends on the function name."
        ),
        scope=Scope.OPERATION,
    )

    def check(self, ctx: AnalysisContext) -> Iterator[Finding]:
        for op in ctx.document.operations:
            operation_id = op.operation_id
            if operation_id is None:
                continue
            suffix = re.sub(r"\W", "_", op.path) + "_" + op.method
            if operation_id.endswith(suffix) and len(operation_id) > len(suffix):
                yield ctx.finding(
                    self.meta,
                    f"{op.label}: operationId {operation_id!r} is auto-generated from the function name.",
                    location=ctx.location(op, pointer=f"{op.pointer}/operationId"),
                    evidence={"operationId": operation_id},
                )


class AmbiguousRequestBody(Rule):
    """A request body on a method whose body semantics are undefined."""

    meta = RuleMeta(
        id="FQG105",
        slug="ambiguous-request-body",
        name="Request body on GET/HEAD/DELETE/TRACE",
        description="requestBody is declared on a method where bodies have no defined semantics.",
        category=Category.QUALITY,
        default_severity=Severity.MEDIUM,
        default_kind=FindingKind.WARNING,
        explanation=(
            "RFC 9110 gives a body on GET, HEAD, DELETE and TRACE no defined meaning; proxies, "
            "caches, browsers and many HTTP clients drop or reject it. FastAPI lets you declare "
            "one, so it passes tests that use an HTTP client that sends it and fails in production."
        ),
        suggestion="Use query parameters, or switch to POST (or PUT/PATCH) if the input is large or structured.",
        scope=Scope.OPERATION,
    )

    def check(self, ctx: AnalysisContext) -> Iterator[Finding]:
        for op in ctx.document.operations:
            if op.method in {"get", "head", "delete", "trace"} and "requestBody" in op.node:
                yield ctx.finding(
                    self.meta,
                    f"{op.label} declares a requestBody; its semantics are undefined for {op.method.upper()}.",
                    location=ctx.location(op, pointer=f"{op.pointer}/requestBody"),
                    severity=Severity.LOW if op.method == "delete" else None,
                    evidence={"method": op.method},
                )


class HttpMethodPolicy(Rule):
    """TRACE by default; any method outside the configured allow-list."""

    meta = RuleMeta(
        id="FQG106",
        slug="http-method-policy",
        name="HTTP method policy",
        description="Flags TRACE operations and, if configured, methods outside policies.allowed-methods.",
        category=Category.QUALITY,
        default_severity=Severity.LOW,
        default_kind=FindingKind.RECOMMENDATION,
        explanation=(
            "TRACE echoes requests back and is rarely needed by an API (it enables cross-site "
            "tracing attacks on misconfigured servers). Teams may additionally restrict the "
            "methods their APIs may use; violations of that explicit policy are reported as "
            "policy violations."
        ),
        suggestion="Remove the operation, or add the method to policies.allowed-methods if intended.",
        scope=Scope.OPERATION,
    )

    def check(self, ctx: AnalysisContext) -> Iterator[Finding]:
        allowed = ctx.config.policies.allowed_methods
        for op in ctx.document.operations:
            if allowed is not None:
                if op.method not in allowed:
                    yield ctx.finding(
                        self.meta,
                        f"{op.label}: method {op.method.upper()} is not in policies.allowed-methods.",
                        location=ctx.location(op),
                        severity=Severity.MEDIUM,
                        kind=FindingKind.POLICY_VIOLATION,
                        evidence={"allowed": list(allowed)},
                    )
            elif op.method == "trace":
                yield ctx.finding(
                    self.meta,
                    f"{op.label}: TRACE operations are rarely appropriate in an API.",
                    location=ctx.location(op),
                )


_ANNOTATION_KEYS = frozenset(
    {"title", "description", "example", "examples", "deprecated", "externalDocs", "$comment", "readOnly", "writeOnly"}
)


def _is_empty_schema(schema: Any) -> bool:
    if schema is None:
        return True
    if not isinstance(schema, dict):
        return False
    return all(key in _ANNOTATION_KEYS or key.startswith("x-") for key in schema)


def _is_json_media(media_type: str) -> bool:
    base = media_type.split(";")[0].strip().lower()
    return base == "application/json" or base.endswith("+json")


class MissingResponseSchema(Rule):
    """A JSON success response whose schema says nothing."""

    meta = RuleMeta(
        id="FQG107",
        slug="missing-response-schema",
        name="Success response without schema",
        description="A 2xx JSON response has an empty schema ({}), so clients get no type information.",
        category=Category.QUALITY,
        default_severity=Severity.INFO,
        default_kind=FindingKind.RECOMMENDATION,
        explanation=(
            "When a FastAPI route has no response_model (or return annotation), the response "
            "schema is empty and SDK generators produce 'any'. That is legal, and sometimes "
            "intentional (proxies, passthrough), so this is a recommendation, not an error."
        ),
        suggestion="Declare response_model=... or a return type annotation, or ignore the path in configuration.",
        scope=Scope.OPERATION,
        options={"ignore-paths": IGNORE_PATHS},
    )

    def check(self, ctx: AnalysisContext) -> Iterator[Finding]:
        doc = ctx.document
        ignored = ctx.option(self.meta, "ignore-paths")
        for op in doc.operations:
            if matches_any(op.path, ignored):
                continue
            for status, response, pointer in doc.response_items(op):
                if not status.upper().startswith("2") or status in {"204", "205"}:
                    continue
                content = response.get("content")
                if not isinstance(content, dict):
                    continue
                for media_type, media in content.items():
                    if not _is_json_media(media_type):
                        continue
                    schema = media.get("schema") if isinstance(media, dict) else None
                    if _is_empty_schema(schema):
                        yield ctx.finding(
                            self.meta,
                            f"{op.label}: response {status} ({media_type}) has an empty schema.",
                            location=ctx.location(op, pointer=f"{pointer}/content/{escape_token(media_type)}"),
                            evidence={"status": status, "mediaType": media_type},
                        )


def _json_type_ok(value: Any, type_name: str) -> bool:
    if type_name == "string":
        return isinstance(value, str)
    if type_name == "integer":
        return isinstance(value, int) and not isinstance(value, bool)
    if type_name == "number":
        return isinstance(value, (int, float)) and not isinstance(value, bool)
    if type_name == "boolean":
        return isinstance(value, bool)
    if type_name == "array":
        return isinstance(value, list)
    if type_name == "object":
        return isinstance(value, dict)
    if type_name == "null":
        return value is None
    return True


_RANGES = (
    ("minimum", "maximum"),
    ("minLength", "maxLength"),
    ("minItems", "maxItems"),
    ("minProperties", "maxProperties"),
)


class InconsistentSchema(Rule):
    """Schemas that contradict themselves."""

    meta = RuleMeta(
        id="FQG108",
        slug="inconsistent-schema",
        name="Inconsistent schema",
        description="A schema contradicts itself (impossible range, enum vs. type, required vs. properties).",
        category=Category.QUALITY,
        default_severity=Severity.MEDIUM,
        default_kind=FindingKind.WARNING,
        explanation=(
            "Examples: minimum greater than maximum (nothing can validate), enum values that do "
            "not match the declared type, or 'required' naming properties that are not declared. "
            "These usually come from hand-edited schemas or incorrect custom json_schema_extra."
        ),
        suggestion="Fix the schema so that at least one value can satisfy it and every required property is declared.",
        scope=Scope.SCHEMA,
    )

    def check(self, ctx: AnalysisContext) -> Iterator[Finding]:
        for schema in iter_schema_nodes(ctx.document):
            node = schema.node
            if "$ref" in node:
                continue
            yield from self._ranges(ctx, schema.pointer, node)
            yield from self._enum(ctx, schema.pointer, node)
            yield from self._required(ctx, schema.pointer, node)

    def _ranges(self, ctx: AnalysisContext, pointer: str, node: dict[str, Any]) -> Iterator[Finding]:
        for low, high in _RANGES:
            a, b = node.get(low), node.get(high)
            if (
                isinstance(a, (int, float))
                and isinstance(b, (int, float))
                and not isinstance(a, bool)
                and not isinstance(b, bool)
                and a > b
            ):
                yield ctx.finding(
                    self.meta,
                    f"{low} ({a}) is greater than {high} ({b}); no value can satisfy this schema.",
                    location=ctx.location(pointer=pointer),
                    evidence={"check": "range", low: a, high: b},
                    kind=FindingKind.DEFECT,
                )

    def _enum(self, ctx: AnalysisContext, pointer: str, node: dict[str, Any]) -> Iterator[Finding]:
        enum, declared = node.get("enum"), node.get("type")
        if not isinstance(enum, list):
            return
        types = [declared] if isinstance(declared, str) else [t for t in declared or [] if isinstance(t, str)]
        if node.get("nullable") is True:
            types.append("null")
        if not types:
            return
        bad = [v for v in enum if not any(_json_type_ok(v, t) for t in types)]
        if bad:
            yield ctx.finding(
                self.meta,
                f"enum contains {len(bad)} value(s) that do not match type {'/'.join(types)}.",
                location=ctx.location(pointer=f"{pointer}/enum"),
                evidence={"check": "enum-type", "type": types, "invalid_values": [repr(v) for v in bad[:5]]},
            )

    def _required(self, ctx: AnalysisContext, pointer: str, node: dict[str, Any]) -> Iterator[Finding]:
        required, properties = node.get("required"), node.get("properties")
        if not isinstance(required, list) or not isinstance(properties, dict):
            return
        if any(key in node for key in ("allOf", "anyOf", "oneOf")):
            return
        missing = [r for r in required if isinstance(r, str) and r not in properties]
        if not missing:
            return
        closed = node.get("additionalProperties") is False
        yield ctx.finding(
            self.meta,
            f"'required' lists {', '.join(repr(m) for m in missing)} which "
            f"{'cannot exist (additionalProperties is false)' if closed else 'have no declared schema'}.",
            location=ctx.location(pointer=f"{pointer}/required"),
            evidence={"check": "required-undeclared", "properties": missing},
            severity=Severity.MEDIUM if closed else Severity.LOW,
            kind=FindingKind.DEFECT if closed else FindingKind.WARNING,
        )


class MissingDescription(Rule):
    """Operations without a description."""

    meta = RuleMeta(
        id="FQG109",
        slug="missing-description",
        name="Operation without description",
        description="An operation has no description.",
        category=Category.QUALITY,
        default_severity=Severity.INFO,
        default_kind=FindingKind.RECOMMENDATION,
        explanation=(
            "In FastAPI the description comes from the handler's docstring (or description=...). "
            "Undocumented operations are hard to adopt and make generated reference docs empty."
        ),
        suggestion="Add a docstring to the handler or pass description=... to the route decorator.",
        scope=Scope.OPERATION,
        options={"ignore-paths": IGNORE_PATHS},
    )

    def check(self, ctx: AnalysisContext) -> Iterator[Finding]:
        ignored = ctx.option(self.meta, "ignore-paths")
        for op in ctx.document.operations:
            text = op.node.get("description")
            if matches_any(op.path, ignored) or (isinstance(text, str) and text.strip()):
                continue
            yield ctx.finding(self.meta, f"{op.label} has no description.", location=ctx.location(op))


class MissingSummary(Rule):
    """Operations without a summary (disabled by default)."""

    meta = RuleMeta(
        id="FQG110",
        slug="missing-summary",
        name="Operation without summary",
        description="An operation has no summary.",
        category=Category.QUALITY,
        default_severity=Severity.INFO,
        default_kind=FindingKind.RECOMMENDATION,
        explanation=(
            "FastAPI always derives a summary from the function name, so this is almost never "
            "triggered for generated documents; enable it for hand-written or merged documents."
        ),
        suggestion="Add a one-line summary to the operation.",
        scope=Scope.OPERATION,
        default_enabled=False,
        options={"ignore-paths": IGNORE_PATHS},
    )

    def check(self, ctx: AnalysisContext) -> Iterator[Finding]:
        ignored = ctx.option(self.meta, "ignore-paths")
        for op in ctx.document.operations:
            text = op.node.get("summary")
            if matches_any(op.path, ignored) or (isinstance(text, str) and text.strip()):
                continue
            yield ctx.finding(self.meta, f"{op.label} has no summary.", location=ctx.location(op))
