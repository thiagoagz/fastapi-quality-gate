"""Shared test helpers (importable as ``helpers`` because tests/ is on sys.path)."""

from __future__ import annotations

import copy
from typing import Any

from fastapi_quality_gate import Config, QualityGate, Report, parse_config
from fastapi_quality_gate.rules import all_metas


def ok_response() -> dict[str, Any]:
    return {"200": {"description": "OK"}}


def op(**overrides: Any) -> dict[str, Any]:
    """An operation with one documented response; keyword args override/extend it."""
    node: dict[str, Any] = {"responses": ok_response()}
    node.update(overrides)
    return node


def spec(
    paths: dict[str, Any] | None = None,
    components: dict[str, Any] | None = None,
    *,
    version: str = "3.1.0",
    **extra: Any,
) -> dict[str, Any]:
    """Build a minimal valid OpenAPI document."""
    doc: dict[str, Any] = {
        "openapi": version,
        "info": {"title": "Test API", "version": "1.0.0"},
        "paths": paths if paths is not None else {},
    }
    if components is not None:
        doc["components"] = components
    doc.update(extra)
    return doc


def config(table: dict[str, Any] | None = None) -> Config:
    """Parse a ``[tool.fqg]`` style table (kebab-case keys)."""
    return parse_config(table or {}, all_metas())


def run(document: dict[str, Any], table: dict[str, Any] | None = None) -> Report:
    """Analyse ``document`` (deep-copied) with an optional configuration table."""
    return QualityGate(config(table)).analyze_openapi(copy.deepcopy(document))


def compare(base: dict[str, Any], target: dict[str, Any], table: dict[str, Any] | None = None) -> Report:
    return QualityGate(config(table)).compare(copy.deepcopy(base), copy.deepcopy(target))


def slugs(report: Report) -> list[str]:
    return [f.slug for f in report.findings]


def only(report: Report, slug: str) -> list[Any]:
    return [f for f in report.findings if f.slug == slug]
