"""Enumeration of Schema Objects inside an OpenAPI document.

``$ref`` objects are returned as leaves (never expanded), so every schema
location is visited exactly once and cyclic models cannot loop.
"""

from __future__ import annotations

from collections.abc import Iterator
from dataclasses import dataclass
from typing import Any

from fastapi_quality_gate.document import OpenAPIDocument
from fastapi_quality_gate.sourcemap import escape_token

_MAP_KEYS = ("properties", "patternProperties", "dependentSchemas", "$defs")
_LIST_KEYS = ("allOf", "anyOf", "oneOf", "prefixItems")
_SINGLE_KEYS = ("items", "additionalProperties", "not", "if", "then", "else", "contains", "propertyNames")


@dataclass(frozen=True)
class SchemaNode:
    """A schema object and its JSON Pointer."""

    pointer: str
    node: dict[str, Any]


def subschemas(node: dict[str, Any], pointer: str) -> Iterator[tuple[str, dict[str, Any]]]:
    """Yield the direct child schemas of ``node`` (not following ``$ref``)."""
    for key in _MAP_KEYS:
        children = node.get(key)
        if isinstance(children, dict):
            for name, child in children.items():
                if isinstance(child, dict):
                    yield f"{pointer}/{key}/{escape_token(str(name))}", child
    for key in _LIST_KEYS:
        children = node.get(key)
        if isinstance(children, list):
            for index, child in enumerate(children):
                if isinstance(child, dict):
                    yield f"{pointer}/{key}/{index}", child
    for key in _SINGLE_KEYS:
        child = node.get(key)
        if isinstance(child, dict):
            yield f"{pointer}/{key}", child
        elif key == "items" and isinstance(child, list):
            for index, item in enumerate(child):
                if isinstance(item, dict):
                    yield f"{pointer}/items/{index}", item


def walk_schema(root: dict[str, Any], pointer: str) -> Iterator[tuple[str, dict[str, Any]]]:
    """Yield ``root`` and every nested subschema, depth-first and iteratively."""
    stack = [(pointer, root)]
    while stack:
        ptr, node = stack.pop()
        yield ptr, node
        children = list(subschemas(node, ptr))
        stack.extend(reversed(children))


def _content_roots(content: Any, pointer: str) -> Iterator[tuple[str, dict[str, Any]]]:
    if not isinstance(content, dict):
        return
    for media_type, media in content.items():
        if isinstance(media, dict) and isinstance(media.get("schema"), dict):
            yield f"{pointer}/{escape_token(str(media_type))}/schema", media["schema"]


def _parameter_roots(param: Any, pointer: str) -> Iterator[tuple[str, dict[str, Any]]]:
    if not isinstance(param, dict):
        return
    if isinstance(param.get("schema"), dict):
        yield f"{pointer}/schema", param["schema"]
    yield from _content_roots(param.get("content"), f"{pointer}/content")


def _response_roots(response: Any, pointer: str) -> Iterator[tuple[str, dict[str, Any]]]:
    if not isinstance(response, dict):
        return
    yield from _content_roots(response.get("content"), f"{pointer}/content")
    headers = response.get("headers")
    if isinstance(headers, dict):
        for name, header in headers.items():
            yield from _parameter_roots(header, f"{pointer}/headers/{escape_token(str(name))}")


def _operation_roots(node: dict[str, Any], pointer: str) -> Iterator[tuple[str, dict[str, Any]]]:
    for index, param in enumerate(node.get("parameters") or []):
        yield from _parameter_roots(param, f"{pointer}/parameters/{index}")
    body = node.get("requestBody")
    if isinstance(body, dict):
        yield from _content_roots(body.get("content"), f"{pointer}/requestBody/content")
    responses = node.get("responses")
    if isinstance(responses, dict):
        for status, response in responses.items():
            yield from _response_roots(response, f"{pointer}/responses/{escape_token(str(status))}")


def schema_roots(doc: OpenAPIDocument) -> Iterator[tuple[str, dict[str, Any]]]:
    """Yield every top-level Schema Object location of the document."""
    components = doc.data.get("components")
    if isinstance(components, dict):
        schemas = components.get("schemas")
        if isinstance(schemas, dict):
            for name, schema in schemas.items():
                if isinstance(schema, dict):
                    yield f"/components/schemas/{escape_token(str(name))}", schema
        for key, handler in (
            ("parameters", _parameter_roots),
            ("responses", _response_roots),
            ("headers", _parameter_roots),
        ):
            group = components.get(key)
            if isinstance(group, dict):
                for name, item in group.items():
                    yield from handler(item, f"/components/{key}/{escape_token(str(name))}")
        bodies = components.get("requestBodies")
        if isinstance(bodies, dict):
            for name, body in bodies.items():
                if isinstance(body, dict):
                    base = f"/components/requestBodies/{escape_token(str(name))}/content"
                    yield from _content_roots(body.get("content"), base)
    for op in doc.operations:
        yield from _operation_roots(dict(op.node), op.pointer)
    for path, item in doc.paths.items():
        if isinstance(item, dict):
            for index, param in enumerate(item.get("parameters") or []):
                yield from _parameter_roots(param, f"/paths/{escape_token(path)}/parameters/{index}")


def iter_schema_nodes(doc: OpenAPIDocument) -> Iterator[SchemaNode]:
    """Yield every schema (top-level and nested) exactly once."""
    for pointer, root in schema_roots(doc):
        for ptr, node in walk_schema(root, pointer):
            yield SchemaNode(ptr, node)
