"""The analysis engine and the public :class:`QualityGate` facade."""

from __future__ import annotations

import os
from collections.abc import Callable, Iterable, Mapping, Sequence
from dataclasses import replace
from datetime import UTC, datetime
from fnmatch import fnmatchcase
from typing import Any

from fastapi_quality_gate._version import __version__
from fastapi_quality_gate.appinfo import AppInfo
from fastapi_quality_gate.config import Config, Exclusion
from fastapi_quality_gate.context import AnalysisContext
from fastapi_quality_gate.contract.diff import compare_documents
from fastapi_quality_gate.document import OpenAPIDocument, SourceInfo, check_tree, load_file, parse_text
from fastapi_quality_gate.errors import FQGError, InputError, RuleExecutionError
from fastapi_quality_gate.models import (
    Finding,
    Report,
    RuleMeta,
    Scope,
    Severity,
    SkippedRule,
    Suppression,
    TargetInfo,
)
from fastapi_quality_gate.rules import all_metas, builtin_rules
from fastapi_quality_gate.rules.base import Rule
from fastapi_quality_gate.schemas import iter_schema_nodes

TOOL_NAME = "fastapi-quality-gate"


def _target_info(doc: OpenAPIDocument, kind: str, name: str | None = None) -> TargetInfo:
    return TargetInfo(
        kind=kind,
        name=name or doc.name,
        title=doc.title,
        api_version=doc.api_version,
        openapi_version=doc.version or None,
        file=doc.source.path,
    )


def _match_exclusion(finding: Finding, exclusion: Exclusion) -> bool:
    if finding.slug != exclusion.rule:
        return False
    loc = finding.location
    if exclusion.path is not None and not (loc.path and fnmatchcase(loc.path, exclusion.path)):
        return False
    if exclusion.method is not None and (loc.method or "").lower() != exclusion.method:
        return False
    return not (exclusion.pointer is not None and not (loc.pointer and fnmatchcase(loc.pointer, exclusion.pointer)))


def _sort_key(finding: Finding) -> tuple[Any, ...]:
    loc = finding.location
    return (-finding.severity, finding.rule_id, loc.path or "", loc.method or "", loc.pointer or "", finding.message)


class QualityGate:
    """Analyse OpenAPI documents and FastAPI applications, and compare contracts.

    Example:
        >>> gate = QualityGate()
        >>> report = gate.analyze_openapi({"openapi": "3.1.0", "info": {"title": "t", "version": "1"}, "paths": {}})
        >>> report.findings
        ()
    """

    def __init__(
        self,
        config: Config | None = None,
        *,
        extra_rules: Sequence[Rule] = (),
        clock: Callable[[], datetime] | None = None,
    ) -> None:
        self.config = config or Config()
        self.extra_rules = tuple(extra_rules)
        self._rules: list[Rule] = [*builtin_rules(), *self.extra_rules]
        self._metas = all_metas(self.extra_rules)
        self._clock = clock or (lambda: datetime.now(UTC))

    @property
    def rule_metas(self) -> Mapping[str, RuleMeta]:
        """Metadata of every known rule and change type, keyed by slug."""
        return self._metas

    # ------------------------------------------------------------ loading
    def load_document(self, source: str | os.PathLike[str] | Mapping[str, Any]) -> OpenAPIDocument:
        """Load a path or an already-parsed mapping into an :class:`OpenAPIDocument`."""
        if isinstance(source, Mapping):
            check_tree(source)
            return OpenAPIDocument(source, name="<mapping>")
        data, info = load_file(os.fspath(source), max_bytes=self.config.max_input_bytes)
        if not isinstance(data, dict):
            raise InputError(f"{source}: the document root must be an object")
        return OpenAPIDocument(data, info)

    # ------------------------------------------------------------ analyse
    def analyze_openapi(self, source: str | os.PathLike[str] | Mapping[str, Any]) -> Report:
        """Analyse an OpenAPI file (JSON/YAML path) or a parsed mapping.

        The document is only *read*; nothing is executed or fetched.
        """
        doc = self.load_document(source)
        kind = "openapi-object" if isinstance(source, Mapping) else "openapi-file"
        return self._analyze(doc, None, _target_info(doc, kind))

    def analyze_openapi_text(self, text: str, fmt: str = "json", *, name: str = "<text>") -> Report:
        """Analyse OpenAPI ``text`` in ``fmt`` (``"json"`` or ``"yaml"``)."""
        if fmt not in {"json", "yaml"}:
            raise InputError("fmt must be 'json' or 'yaml'")
        if len(text.encode("utf-8")) > self.config.max_input_bytes:
            raise InputError(f"{name}: input exceeds the {self.config.max_input_bytes:,}-byte limit")
        data = parse_text(text, fmt, origin=name)
        if not isinstance(data, dict):
            raise InputError(f"{name}: the document root must be an object")
        doc = OpenAPIDocument(data, SourceInfo(path=name, text=text, format=fmt), name=name)
        return self._analyze(doc, None, _target_info(doc, "openapi-file"))

    def analyze_app(self, app: object, *, name: str | None = None) -> Report:
        """Analyse a FastAPI application *object* (already imported by the caller).

        Importing an application executes its module-level code; this method
        never imports anything.  Use :func:`fastapi_quality_gate.integrations.fastapi.load_app`
        to import by ``module:attribute`` string.
        """
        from fastapi_quality_gate.integrations.fastapi import inspect_app

        schema, info = inspect_app(app, import_string=name)
        doc = OpenAPIDocument(schema, name=name or info.title)
        check_tree(schema)
        target = replace(_target_info(doc, "fastapi-app", name or info.title), file=info.module_file)
        report = self._analyze(doc, info, target)
        if info.warnings:
            report = replace(report, notes=(*report.notes, *(f"python warning: {w}" for w in info.warnings)))
        return report

    def _analyze(self, doc: OpenAPIDocument, app: AppInfo | None, target: TargetInfo) -> Report:
        ctx = AnalysisContext(doc, self.config, app)
        findings: list[Finding] = []
        executed: list[RuleMeta] = []
        skipped: list[SkippedRule] = []
        checks = 0
        schema_count: int | None = None
        for rule in self._rules:
            meta = rule.meta
            if not self.config.is_enabled(meta):
                skipped.append(SkippedRule(meta.id, meta.slug, "disabled"))
                continue
            if meta.requires_app and app is None:
                skipped.append(SkippedRule(meta.id, meta.slug, "requires a FastAPI application (--app)"))
                continue
            if not doc.is_supported and not rule.runs_on_unsupported_versions:
                skipped.append(SkippedRule(meta.id, meta.slug, "unsupported OpenAPI version"))
                continue
            try:
                findings.extend(rule.check(ctx))
            except FQGError:
                raise
            except Exception as exc:
                raise RuleExecutionError(meta.id, exc) from exc
            executed.append(meta)
            if meta.scope is Scope.OPERATION:
                checks += len(doc.operations)
            elif meta.scope is Scope.SCHEMA:
                if schema_count is None:
                    schema_count = sum(1 for _ in iter_schema_nodes(doc))
                checks += schema_count
            elif meta.scope is Scope.APP and app is not None:
                checks += len(app.routes) or 1
            else:
                checks += 1
        return self._finish("check", target, None, findings, executed, skipped, checks)

    # ------------------------------------------------------------ compare
    def compare(
        self,
        base: str | os.PathLike[str] | Mapping[str, Any],
        target: str | os.PathLike[str] | Mapping[str, Any],
    ) -> Report:
        """Compare two OpenAPI documents and classify every change."""
        base_doc, target_doc = self.load_document(base), self.load_document(target)
        for label, doc in (("base", base_doc), ("target", target_doc)):
            if not doc.is_supported:
                raise InputError(
                    f"{label} document: OpenAPI version {doc.version!r} is not supported (3.0.x/3.1.x only)"
                )
        findings, compared = compare_documents(base_doc, target_doc, self.config)
        executed = [m for m in self._metas.values() if m.scope is Scope.CONTRACT and self.config.is_enabled(m)]
        skipped = [
            SkippedRule(m.id, m.slug, "disabled")
            for m in self._metas.values()
            if m.scope is Scope.CONTRACT and not self.config.is_enabled(m)
        ]
        base_kind = "openapi-object" if isinstance(base, Mapping) else "openapi-file"
        target_kind = "openapi-object" if isinstance(target, Mapping) else "openapi-file"
        return self._finish(
            "compare",
            _target_info(target_doc, target_kind),
            _target_info(base_doc, base_kind),
            findings,
            executed,
            skipped,
            compared,
        )

    # ------------------------------------------------------------- finish
    def _finish(
        self,
        mode: str,
        target: TargetInfo,
        base: TargetInfo | None,
        findings: Iterable[Finding],
        executed: list[RuleMeta],
        skipped: list[SkippedRule],
        checks: int,
    ) -> Report:
        active: list[Finding] = []
        suppressed: list[Finding] = []
        below_minimum = 0
        for finding in findings:
            exclusion = next((e for e in self.config.exclusions if _match_exclusion(finding, e)), None)
            if exclusion is not None:
                suppressed.append(replace(finding, suppression=Suppression(exclusion.reason)))
            elif finding.severity < self.config.min_severity:
                below_minimum += 1
            else:
                active.append(finding)
        active.sort(key=_sort_key)
        suppressed.sort(key=_sort_key)
        return Report(
            tool_name=TOOL_NAME,
            tool_version=__version__,
            generated_at=self._clock(),
            mode=mode,
            target=target,
            base=base,
            findings=tuple(active),
            suppressed=tuple(suppressed),
            rules_executed=tuple(executed),
            rules_skipped=tuple(skipped),
            checks_performed=checks,
            filtered_below_min_severity=below_minimum,
        )


def severity_threshold(value: str | Severity | None) -> Severity | None:
    """Convert ``"high"``/``Severity.HIGH``/``"none"``/``None`` to a threshold."""
    if value is None or (isinstance(value, str) and value.lower() == "none"):
        return None
    return value if isinstance(value, Severity) else Severity.parse(value)
