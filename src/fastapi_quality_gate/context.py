"""The per-run object handed to every rule."""

from __future__ import annotations

from collections.abc import Mapping
from typing import Any

from fastapi_quality_gate.appinfo import AppInfo, RouteInfo
from fastapi_quality_gate.config import Config
from fastapi_quality_gate.document import OpenAPIDocument, Operation
from fastapi_quality_gate.models import ChangeClass, Finding, FindingKind, Location, RuleMeta, Severity


class AnalysisContext:
    """Immutable-ish bundle: the document, configuration and optional app data."""

    def __init__(self, document: OpenAPIDocument, config: Config, app: AppInfo | None = None) -> None:
        self.document = document
        self.config = config
        self.app = app

    # -- options -----------------------------------------------------------
    def option(self, meta: RuleMeta, name: str) -> Any:
        """Return a rule option (configured value or declared default)."""
        return self.config.option(meta, name)

    # -- locations ---------------------------------------------------------
    def location(
        self,
        op: Operation | None = None,
        *,
        pointer: str | None = None,
        path: str | None = None,
        method: str | None = None,
        anchor: Operation | None = None,
    ) -> Location:
        """Build a :class:`Location`, filling file/line from the best source.

        In ``--app`` mode the handler function's source position wins over the
        (non-existent) OpenAPI file position, because that is where the developer
        edits the code.
        """
        if op is not None:
            pointer = pointer if pointer is not None else op.pointer
            path, method = op.path, op.method
        file: str | None = self.document.source.path
        line = column = None
        position = self.document.position(pointer) if file else None
        if position:
            line, column = position
        handler: str | None = None
        lookup_path, lookup_method = (
            (path, method) if path else (anchor.path, anchor.method) if anchor else (None, None)
        )
        if self.app is not None and lookup_path:
            route = self.app.handler_for(lookup_method, lookup_path)
            if route is not None:
                handler = route.handler
                if route.file:
                    file, line, column = route.file, route.line, None
        return Location(pointer, method, path, file, line, column, handler)

    def app_location(self, line: int | None = None) -> Location:
        """Location of an application-level fact (CORS, ``debug``): the module that built the app."""
        file = self.app.module_file if self.app is not None else None
        return Location(file=file, line=line if file else None)

    def route_location(self, route: RouteInfo) -> Location:
        """Location of an application route (its handler's source position)."""
        method = route.methods[0] if len(route.methods) == 1 else None
        return Location(
            pointer=None,
            method=method,
            path=route.path,
            file=route.file,
            line=route.line,
            handler=route.handler,
        )

    # -- findings ----------------------------------------------------------
    def finding(
        self,
        meta: RuleMeta,
        message: str,
        *,
        location: Location | None = None,
        evidence: Mapping[str, Any] | None = None,
        severity: Severity | None = None,
        kind: FindingKind | None = None,
        suggestion: str | None = None,
        change_class: ChangeClass | None = None,
    ) -> Finding:
        """Create a finding; a configured severity always beats the rule's choice."""
        # NB: Severity.INFO == 0 is falsy, so never combine severities with ``or``.
        chosen = self.config.severity_override(meta)
        if chosen is None:
            chosen = severity if severity is not None else meta.default_severity
        return Finding(
            rule_id=meta.id,
            slug=meta.slug,
            severity=chosen,
            kind=kind or meta.default_kind,
            category=meta.category,
            message=message,
            location=location or Location(),
            evidence=dict(evidence or {}),
            explanation=meta.explanation,
            suggestion=suggestion if suggestion is not None else meta.suggestion,
            change_class=change_class or meta.change_class,
        )
