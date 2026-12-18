"""Structural rules (FQG0xx).

These are deliberately minimal: they only verify what the other analyses need
in order to be trustworthy.  Full JSON-Schema validation of an OpenAPI document
is the job of ``openapi-spec-validator`` or Redocly; FQG does not duplicate it.
"""

from __future__ import annotations

from collections.abc import Iterable, Iterator
from typing import Any

from fastapi_quality_gate.context import AnalysisContext
from fastapi_quality_gate.models import Category, Finding, FindingKind, RuleMeta, Scope, Severity
from fastapi_quality_gate.rules.base import Rule
from fastapi_quality_gate.sourcemap import escape_token

_PARAM_LOCATIONS = frozenset({"query", "header", "path", "cookie"})


class InvalidStructure(Rule):
    """Mandatory OpenAPI fields are missing or have the wrong type."""

    meta = RuleMeta(
        id="FQG001",
        slug="invalid-structure",
        name="Invalid document structure",
        description="A field required by the OpenAPI Specification is missing or malformed.",
        category=Category.STRUCTURE,
        default_severity=Severity.HIGH,
        default_kind=FindingKind.DEFECT,
        explanation=(
            "The OpenAPI Specification marks these fields as required. Tools that consume the "
            "document (client generators, gateways, FQG's own rules) may reject it or silently "
            "ignore the affected part. This rule is intentionally minimal; use "
            "openapi-spec-validator for exhaustive schema validation."
        ),
        suggestion="Add or correct the field named in the finding.",
        scope=Scope.DOCUMENT,
    )
    runs_on_unsupported_versions = True

    def check(self, ctx: AnalysisContext) -> Iterator[Finding]:
        doc = ctx.document
        data = doc.data
        if "openapi" not in data and "swagger" not in data:
            yield self._f(ctx, "Missing required field 'openapi'.", "", "openapi")
            return
        if not doc.is_supported:
            return  # FQG003 reports the version; the rest of the shape differs.
        info = data.get("info")
        if not isinstance(info, dict):
            yield self._f(ctx, "Missing required object 'info'.", "/info", "info")
        else:
            for key in ("title", "version"):
                if not isinstance(info.get(key), str):
                    yield self._f(ctx, f"'info.{key}' is required and must be a string.", f"/info/{key}", f"info.{key}")
        if "paths" in data and not isinstance(data["paths"], dict):
            yield self._f(ctx, "'paths' must be an object.", "/paths", "paths")
        has_content = any(key in data for key in ("paths", "components", "webhooks"))
        if not has_content or (not doc.is_31 and "paths" not in data):
            yield self._f(
                ctx,
                "The document must contain 'paths' (OpenAPI 3.0) or at least one of "
                "'paths', 'components' or 'webhooks' (OpenAPI 3.1).",
                "",
                "paths",
            )
        yield from self._paths(ctx)

    def _paths(self, ctx: AnalysisContext) -> Iterator[Finding]:
        doc = ctx.document
        for path, item in doc.paths.items():
            ptr = f"/paths/{escape_token(path)}"
            if not path.startswith("/"):
                yield self._f(ctx, f"Path {path!r} must start with '/'.", ptr, "path")
            if not isinstance(item, dict):
                yield self._f(ctx, f"Path item {path!r} must be an object.", ptr, "pathItem")
        for op in doc.operations:
            responses = op.node.get("responses")
            if not doc.is_31 and (not isinstance(responses, dict) or not responses):
                yield self._f(
                    ctx,
                    f"{op.label}: 'responses' must be a non-empty object (OpenAPI 3.0).",
                    f"{op.pointer}/responses",
                    "responses",
                    op,
                )
            for status, node, pointer in doc.response_items(op):
                if not isinstance(node.get("description"), str):
                    yield self._f(
                        ctx,
                        f"{op.label}: response {status} has no 'description'.",
                        pointer or f"{op.pointer}/responses/{status}",
                        "response.description",
                        op,
                    )
            for param in doc.parameters(op):
                if param.name is None or param.location not in _PARAM_LOCATIONS:
                    yield self._f(
                        ctx,
                        f"{op.label}: parameter needs a string 'name' and 'in' of query, header, path or cookie.",
                        param.pointer,
                        "parameter",
                        op,
                    )
            body, body_pointer = doc.request_body(op)
            if isinstance(body, dict) and not isinstance(body.get("content"), dict):
                yield self._f(
                    ctx,
                    f"{op.label}: 'requestBody' needs a 'content' object.",
                    body_pointer or f"{op.pointer}/requestBody",
                    "requestBody.content",
                    op,
                )

    def _f(self, ctx: AnalysisContext, message: str, pointer: str, field: str, op: Any = None) -> Finding:
        return ctx.finding(self.meta, message, location=ctx.location(op, pointer=pointer), evidence={"field": field})


class UnresolvedRef(Rule):
    """A local ``$ref`` points to nothing."""

    meta = RuleMeta(
        id="FQG002",
        slug="unresolved-ref",
        name="Unresolved reference",
        description="A local $ref does not resolve to an object inside the document.",
        category=Category.STRUCTURE,
        default_severity=Severity.HIGH,
        default_kind=FindingKind.DEFECT,
        explanation=(
            "A dangling reference makes the contract incomplete: generated clients fail or "
            "produce 'any' types, and other FQG rules cannot see the referenced schema."
        ),
        suggestion="Define the referenced component or fix the reference path.",
        scope=Scope.DOCUMENT,
    )

    def check(self, ctx: AnalysisContext) -> Iterator[Finding]:
        doc = ctx.document
        for pointer, ref in doc.refs:
            if ref.startswith("#") and doc.resolve_ref(ref) is None:
                yield ctx.finding(
                    self.meta,
                    f"Reference {ref!r} does not resolve.",
                    location=ctx.location(pointer=f"{pointer}/$ref"),
                    evidence={"ref": ref},
                )


class UnsupportedVersion(Rule):
    """The document is not OpenAPI 3.0.x / 3.1.x."""

    meta = RuleMeta(
        id="FQG003",
        slug="unsupported-openapi-version",
        name="Unsupported OpenAPI version",
        description="FQG analyses OpenAPI 3.0.x and 3.1.x; other versions are not analysed.",
        category=Category.STRUCTURE,
        default_severity=Severity.HIGH,
        default_kind=FindingKind.UNVERIFIABLE,
        explanation=(
            "Swagger 2.0 and OpenAPI 3.2 differ structurally from 3.0/3.1. Instead of producing "
            "possibly wrong results, FQG skips every rule except the structural ones. The severity is "
            "HIGH so that a CI gate does not pass silently on a document that was never analysed."
        ),
        suggestion="Convert the document to OpenAPI 3.0 or 3.1 before analysing it.",
        scope=Scope.DOCUMENT,
    )
    runs_on_unsupported_versions = True

    def check(self, ctx: AnalysisContext) -> Iterable[Finding]:
        doc = ctx.document
        if doc.version and not doc.is_supported:
            yield ctx.finding(
                self.meta,
                f"OpenAPI version {doc.version!r} is not supported; only 3.0.x and 3.1.x are analysed.",
                location=ctx.location(pointer="/openapi" if "openapi" in doc.data else "/swagger"),
                evidence={"version": doc.version},
            )


class ExternalRefNotFollowed(Rule):
    """A ``$ref`` leaves the document and is intentionally not followed."""

    meta = RuleMeta(
        id="FQG004",
        slug="external-ref-not-followed",
        name="External reference not followed",
        description="A $ref to another file or URL was found; FQG never follows it.",
        category=Category.STRUCTURE,
        default_severity=Severity.INFO,
        default_kind=FindingKind.UNVERIFIABLE,
        explanation=(
            "Following references to files or URLs inside untrusted documents enables path "
            "traversal and server-side request forgery, so FQG never does it. Anything that "
            "lives only in the referenced file is therefore not analysed."
        ),
        suggestion="Bundle the document first (for example with 'redocly bundle') and analyse the result.",
        scope=Scope.DOCUMENT,
    )

    def check(self, ctx: AnalysisContext) -> Iterator[Finding]:
        for pointer, ref in ctx.document.refs:
            if not ref.startswith("#"):
                yield ctx.finding(
                    self.meta,
                    f"External reference {ref!r} was not followed.",
                    location=ctx.location(pointer=f"{pointer}/$ref"),
                    evidence={"ref": ref},
                )
