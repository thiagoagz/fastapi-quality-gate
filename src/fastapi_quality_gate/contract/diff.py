"""Semantic comparison of two OpenAPI documents (``fqg compare``).

Operations are matched by *normalised* path template and method, so renaming a
path variable is not reported as a removal plus an addition.  Everything that
the HTTP wire format can observe is compared with the directional semantics of
:mod:`fastapi_quality_gate.contract.schema_diff`.
"""

from __future__ import annotations

from collections.abc import Sequence
from typing import Any

from fastapi_quality_gate.config import Config
from fastapi_quality_gate.context import AnalysisContext
from fastapi_quality_gate.contract.catalog import CHANGE_TYPES, severity_for
from fastapi_quality_gate.contract.schema_diff import Role, SchemaChange, SchemaComparator
from fastapi_quality_gate.document import (
    OpenAPIDocument,
    Operation,
    Parameter,
    normalize_template,
    path_template_vars,
)
from fastapi_quality_gate.models import ChangeClass, Finding, Location
from fastapi_quality_gate.sourcemap import escape_token

B, P, N = ChangeClass.BREAKING, ChangeClass.POTENTIALLY_BREAKING, ChangeClass.NON_BREAKING


def _media_key(media_type: str) -> str:
    return media_type.split(";")[0].strip().lower()


def _media_map(content: Any) -> dict[str, tuple[Any, str]]:
    result: dict[str, tuple[Any, str]] = {}
    if isinstance(content, dict):
        for media_type, media in content.items():
            result.setdefault(_media_key(str(media_type)), (media, str(media_type)))
    return result


def _pair_operations(
    base: Sequence[Operation], target: Sequence[Operation]
) -> list[tuple[Operation | None, Operation | None]]:
    """Pair operations by normalised path template and method.

    Two paths such as ``/u/{id}`` and ``/u/{user_id}`` have the same template (FQG102 reports that
    ambiguity), so several operations may share one key. They are paired by *exact path first*, then
    in document order; whatever is left over is removed/added. Nothing is dropped silently.
    """
    groups: dict[tuple[str, str], tuple[list[Operation], list[Operation]]] = {}
    for op in base:
        groups.setdefault((normalize_template(op.path), op.method), ([], []))[0].append(op)
    for op in target:
        groups.setdefault((normalize_template(op.path), op.method), ([], []))[1].append(op)
    pairs: list[tuple[Operation | None, Operation | None]] = []
    for old, new in groups.values():
        remaining = list(new)
        unmatched: list[Operation] = []
        matched: dict[int, Operation] = {}
        for index, op in enumerate(old):
            twin = next((c for c in remaining if c.path == op.path), None)
            if twin is None:
                unmatched.append(op)
            else:
                remaining.remove(twin)
                matched[index] = twin
        pairs.extend((op, matched[index]) for index, op in enumerate(old) if index in matched)
        for op in unmatched:
            pairs.append((op, remaining.pop(0) if remaining else None))  # noqa: PERF401
        pairs.extend((None, op) for op in remaining)
    return pairs


def _param_key(param: Parameter, rename: dict[str, str]) -> tuple[str, str]:
    name = param.name or ""
    if param.location == "path":
        name = rename.get(name, name)
    if param.location == "header":
        name = name.lower()
    return (param.location or "", name)


def _auto_422(response: Any) -> bool:
    """True for FastAPI's automatic validation-error response."""
    content = response.get("content") if isinstance(response, dict) else None
    if not isinstance(content, dict):
        return False
    for media in content.values():
        schema = media.get("schema") if isinstance(media, dict) else None
        ref = schema.get("$ref") if isinstance(schema, dict) else None
        if isinstance(ref, str) and ref.endswith("/HTTPValidationError"):
            return True
    return False


class ContractComparator:
    """Produces the :class:`Finding` list describing ``base -> target``."""

    def __init__(self, base: OpenAPIDocument, target: OpenAPIDocument, config: Config) -> None:
        self.base = base
        self.target = target
        self.config = config
        self._schemas = SchemaComparator(base, target)
        self._ctx = AnalysisContext(target, config)
        self.findings: list[Finding] = []
        self.operations_compared = 0

    # ------------------------------------------------------------- helpers
    def _location(
        self, doc: OpenAPIDocument, pointer: str | None, method: str | None = None, path: str | None = None
    ) -> Location:
        file = doc.source.path
        line = column = None
        position = doc.position(pointer) if file else None
        if position:
            line, column = position
        return Location(pointer, method, path, file, line, column)

    def _emit(
        self,
        slug: str,
        message: str,
        *,
        change_class: ChangeClass | None = None,
        op: Operation | None = None,
        base_op: Operation | None = None,
        pointer: str | None = None,
        use_base: bool = False,
        evidence: dict[str, Any] | None = None,
    ) -> None:
        meta = CHANGE_TYPES[slug]
        if not self.config.is_enabled(meta):
            return
        cls = change_class or meta.change_class
        assert cls is not None
        anchor = base_op if use_base and base_op is not None else op
        doc = self.base if use_base else self.target
        if pointer is None and anchor is not None:
            pointer = anchor.pointer
        location = self._location(doc, pointer, anchor.method if anchor else None, anchor.path if anchor else None)
        severity = severity_for(cls) if meta.change_class is None or meta.change_class != cls else None
        self.findings.append(
            self._ctx.finding(meta, message, location=location, evidence=evidence, severity=severity, change_class=cls)
        )

    def _emit_schema_changes(self, changes: list[SchemaChange], label: str, op: Operation, base_op: Operation) -> None:
        for change in changes:
            where = f"{label}: {change.path}: " if change.path else f"{label}: "
            use_base = change.target_pointer is None and change.base_pointer is not None
            self._emit(
                change.slug,
                f"{op.label}: {where}{change.message}",
                change_class=change.change_class,
                op=op,
                base_op=base_op,
                pointer=change.base_pointer if use_base else change.target_pointer,
                use_base=use_base,
                evidence={"schema_path": change.path, **change.evidence},
            )

    # ---------------------------------------------------------------- main
    def run(self) -> list[Finding]:
        """Compare the documents and return all findings."""
        base_ops = self.base.operations
        target_ops = self.target.operations
        for base_op, target_op in _pair_operations(base_ops, target_ops):
            if target_op is None:
                assert base_op is not None
                self._removed(base_op)
            elif base_op is None:
                self._emit("endpoint-added", f"{target_op.label} was added.", op=target_op)
            else:
                self._compare_operation(base_op, target_op)
            self.operations_compared += 1
        self._compare_security_schemes(base_ops)
        return self.findings

    def _removed(self, base_op: Operation) -> None:
        if base_op.node.get("deprecated") is True:
            self._emit(
                "endpoint-removed-after-deprecation",
                f"{base_op.label} was removed (it was deprecated).",
                op=base_op,
                base_op=base_op,
                use_base=True,
            )
        else:
            self._emit("endpoint-removed", f"{base_op.label} was removed.", op=base_op, base_op=base_op, use_base=True)

    def _compare_operation(self, base_op: Operation, op: Operation) -> None:
        rename = self._path_renames(base_op, op)
        self._flags(base_op, op)
        self._parameters(base_op, op, rename)
        self._request_body(base_op, op)
        self._responses(base_op, op)
        self._security(base_op, op)

    def _path_renames(self, base_op: Operation, op: Operation) -> dict[str, str]:
        rename: dict[str, str] = {}
        if base_op.path == op.path:
            return rename
        old_vars, new_vars = path_template_vars(base_op.path), path_template_vars(op.path)
        for before, after in zip(old_vars, new_vars, strict=False):
            if before != after:
                rename[before] = after
                self._emit(
                    "path-parameter-renamed",
                    f"{op.label}: path variable {{{before}}} was renamed to {{{after}}} (was {base_op.path}).",
                    op=op,
                    pointer=op.pointer.rsplit("/", 1)[0],
                    evidence={"before": before, "after": after},
                )
        return rename

    def _flags(self, base_op: Operation, op: Operation) -> None:
        was, now = base_op.node.get("deprecated") is True, op.node.get("deprecated") is True
        if now and not was:
            self._emit("endpoint-deprecated", f"{op.label} is now deprecated.", op=op)
        elif was and not now:
            self._emit("endpoint-deprecation-removed", f"{op.label} is no longer deprecated.", op=op)
        before, after = base_op.operation_id, op.operation_id
        if before != after:
            shown = (repr(before) if before is not None else "none", repr(after) if after is not None else "none")
            self._emit(
                "operation-id-changed",
                f"{op.label}: operationId changed from {shown[0]} to {shown[1]}; generated SDK methods are renamed.",
                op=op,
                pointer=f"{op.pointer}/operationId" if after is not None else op.pointer,
                evidence={"before": before, "after": after},
            )

    # --------------------------------------------------------- parameters
    def _parameters(self, base_op: Operation, op: Operation, rename: dict[str, str]) -> None:
        old = {_param_key(p, rename): p for p in self.base.parameters(base_op)}
        new = {_param_key(p, {}): p for p in self.target.parameters(op)}
        removed = {k: v for k, v in old.items() if k not in new}
        added = {k: v for k, v in new.items() if k not in old}
        for loc, name in list(removed):
            moved = next((k for k in added if k[1] == name and k[0] != loc), None)
            if moved is not None:
                self._emit(
                    "parameter-location-changed",
                    f"{op.label}: parameter {name!r} moved from {loc} to {moved[0]}.",
                    op=op,
                    pointer=added[moved].pointer,
                    evidence={"before": loc, "after": moved[0]},
                )
                del removed[(loc, name)]
                del added[moved]
        for (loc, name), param in removed.items():
            self._emit(
                "parameter-removed",
                f"{op.label}: {loc} parameter {name!r} was removed.",
                op=op,
                base_op=base_op,
                pointer=param.pointer,
                use_base=True,
                evidence={"parameter": name, "in": loc},
            )
        for (loc, name), param in added.items():
            if param.required:
                self._emit(
                    "parameter-added-required",
                    f"{op.label}: required {loc} parameter {name!r} was added.",
                    op=op,
                    pointer=param.pointer,
                    evidence={"parameter": name, "in": loc},
                )
            else:
                self._emit(
                    "parameter-added-optional",
                    f"{op.label}: optional {loc} parameter {name!r} was added.",
                    op=op,
                    pointer=param.pointer,
                    evidence={"parameter": name, "in": loc},
                )
        for key, new_param in new.items():
            old_param = old.get(key)
            if old_param is None:
                continue
            loc, name = key
            if new_param.required and not old_param.required:
                self._emit(
                    "parameter-became-required",
                    f"{op.label}: {loc} parameter {name!r} became required.",
                    op=op,
                    pointer=new_param.pointer,
                    evidence={"parameter": name, "in": loc},
                )
            elif old_param.required and not new_param.required:
                self._emit(
                    "parameter-became-optional",
                    f"{op.label}: {loc} parameter {name!r} became optional.",
                    op=op,
                    pointer=new_param.pointer,
                    evidence={"parameter": name, "in": loc},
                )
            changes = self._schemas.compare(
                old_param.schema,
                new_param.schema,
                Role.REQUEST,
                f"{old_param.pointer}/schema",
                f"{new_param.pointer}/schema",
            )
            self._emit_schema_changes(changes, f"{loc} parameter {name!r}", op, base_op)
            self._style(old_param, new_param, loc, name, op)

    def _style(self, old: Parameter, new: Parameter, loc: str, name: str, op: Operation) -> None:
        def effective(param: Parameter) -> tuple[str, bool]:
            style = param.node.get("style")
            if not isinstance(style, str):
                style = "form" if param.location in {"query", "cookie"} else "simple"
            explode = param.node.get("explode")
            return style, explode if isinstance(explode, bool) else style == "form"

        resolved, _ = self.target.resolve(new.schema, None)
        kind = resolved.get("type") if isinstance(resolved, dict) else None
        if kind in {"array", "object"} and effective(old) != effective(new):
            self._emit(
                "parameter-style-changed",
                f"{op.label}: {loc} parameter {name!r} serialisation changed "
                f"from {effective(old)} to {effective(new)}.",
                op=op,
                pointer=new.pointer,
                evidence={"before": list(effective(old)), "after": list(effective(new))},
            )

    # ------------------------------------------------------- request body
    def _request_body(self, base_op: Operation, op: Operation) -> None:
        old, old_ptr = self.base.request_body(base_op)
        new, new_ptr = self.target.request_body(op)
        old = old if isinstance(old, dict) else None
        new = new if isinstance(new, dict) else None
        if old is None and new is None:
            return
        if old is None and new is not None:
            slug = "request-body-added-required" if new.get("required") is True else "request-body-added-optional"
            self._emit(slug, f"{op.label}: a request body was added.", op=op, pointer=new_ptr)
            return
        if new is None and old is not None:
            self._emit(
                "request-body-removed",
                f"{op.label}: the request body was removed.",
                op=op,
                base_op=base_op,
                pointer=old_ptr,
                use_base=True,
            )
            return
        assert old is not None
        assert new is not None
        was, now = old.get("required") is True, new.get("required") is True
        if now and not was:
            self._emit(
                "request-body-became-required", f"{op.label}: the request body became required.", op=op, pointer=new_ptr
            )
        elif was and not now:
            self._emit(
                "request-body-became-optional", f"{op.label}: the request body became optional.", op=op, pointer=new_ptr
            )
        old_media, new_media = _media_map(old.get("content")), _media_map(new.get("content"))
        for key, (_, raw) in old_media.items():
            if key not in new_media:
                self._emit(
                    "request-media-type-removed",
                    f"{op.label}: request media type {key!r} was removed.",
                    op=op,
                    base_op=base_op,
                    pointer=f"{old_ptr}/content/{escape_token(raw)}",
                    use_base=True,
                    evidence={"mediaType": key},
                )
        for key, (_, raw) in new_media.items():
            if key not in old_media:
                self._emit(
                    "request-media-type-added",
                    f"{op.label}: request media type {key!r} was added.",
                    op=op,
                    pointer=f"{new_ptr}/content/{escape_token(raw)}",
                    evidence={"mediaType": key},
                )
        for key, (old_m, old_raw) in old_media.items():
            if key in new_media:
                new_m, new_raw = new_media[key]
                changes = self._schemas.compare(
                    old_m.get("schema") if isinstance(old_m, dict) else None,
                    new_m.get("schema") if isinstance(new_m, dict) else None,
                    Role.REQUEST,
                    f"{old_ptr}/content/{escape_token(old_raw)}/schema",
                    f"{new_ptr}/content/{escape_token(new_raw)}/schema",
                )
                self._emit_schema_changes(changes, f"request body ({key})", op, base_op)

    # ---------------------------------------------------------- responses
    def _responses(self, base_op: Operation, op: Operation) -> None:
        old = {s.upper(): (r, p) for s, r, p in self.base.response_items(base_op)}
        new = {s.upper(): (r, p) for s, r, p in self.target.response_items(op)}
        for status, (response, ptr) in old.items():
            if status == "422" and _auto_422(response):
                continue
            if status not in new:
                slug = "response-success-removed" if status.startswith("2") else "response-error-removed"
                self._emit(
                    slug,
                    f"{op.label}: response {status} was removed.",
                    op=op,
                    base_op=base_op,
                    pointer=ptr,
                    use_base=True,
                    evidence={"status": status},
                )
        for status, (response, ptr) in new.items():
            if status == "422" and _auto_422(response):
                continue
            if status not in old:
                self._emit(
                    "response-added",
                    f"{op.label}: response {status} was added.",
                    op=op,
                    pointer=ptr,
                    evidence={"status": status},
                )
        for status, (old_resp, old_ptr) in old.items():
            if status not in new or (status == "422" and _auto_422(old_resp)):
                continue
            new_resp, new_ptr = new[status]
            self._response(base_op, op, status, old_resp, old_ptr or "", new_resp, new_ptr or "")

    def _response(
        self, base_op: Operation, op: Operation, status: str, old: Any, old_ptr: str, new: Any, new_ptr: str
    ) -> None:
        success = status.startswith("2")
        old_media, new_media = _media_map(old.get("content")), _media_map(new.get("content"))
        for key, (_, raw) in old_media.items():
            if key not in new_media:
                self._emit(
                    "response-media-type-removed",
                    f"{op.label}: response {status} no longer offers {key!r}.",
                    change_class=B if success else P,
                    op=op,
                    base_op=base_op,
                    pointer=f"{old_ptr}/content/{escape_token(raw)}",
                    use_base=True,
                    evidence={"status": status, "mediaType": key},
                )
        for key, (_, raw) in new_media.items():
            if key not in old_media:
                self._emit(
                    "response-media-type-added",
                    f"{op.label}: response {status} now also offers {key!r}.",
                    op=op,
                    pointer=f"{new_ptr}/content/{escape_token(raw)}",
                    evidence={"status": status, "mediaType": key},
                )
        for key, (old_m, old_raw) in old_media.items():
            if key in new_media:
                new_m, new_raw = new_media[key]
                changes = self._schemas.compare(
                    old_m.get("schema") if isinstance(old_m, dict) else None,
                    new_m.get("schema") if isinstance(new_m, dict) else None,
                    Role.RESPONSE,
                    f"{old_ptr}/content/{escape_token(old_raw)}/schema",
                    f"{new_ptr}/content/{escape_token(new_raw)}/schema",
                )
                self._emit_schema_changes(changes, f"response {status} ({key})", op, base_op)
        old_headers = old.get("headers") if isinstance(old.get("headers"), dict) else {}
        new_headers = {k.lower() for k in new.get("headers", {})} if isinstance(new.get("headers"), dict) else set()
        for header in old_headers:
            if str(header).lower() not in new_headers:
                self._emit(
                    "response-header-removed",
                    f"{op.label}: response {status} no longer sends header {header!r}.",
                    op=op,
                    base_op=base_op,
                    pointer=f"{old_ptr}/headers/{escape_token(str(header))}",
                    use_base=True,
                    evidence={"status": status, "header": str(header)},
                )

    # ----------------------------------------------------------- security
    def _security(self, base_op: Operation, op: Operation) -> None:
        old = [] if self.base.allows_anonymous(base_op) else self.base.effective_security(base_op)
        new = [] if self.target.allows_anonymous(op) else self.target.effective_security(op)
        pointer = f"{op.pointer}/security" if "security" in op.node else "/security"
        if not old and new:
            self._emit(
                "security-requirement-added",
                f"{op.label}: now requires authentication ({_describe_security(new)}).",
                op=op,
                pointer=pointer,
                evidence={"after": new},
            )
            return
        if old and not new:
            self._emit(
                "security-requirement-removed",
                f"{op.label}: no longer requires authentication (was {_describe_security(old)}).",
                op=op,
                pointer=pointer,
                evidence={"before": old},
            )
            return
        if not old:
            return
        unsatisfied = [alt for alt in old if not any(_accepts(candidate, alt) for candidate in new)]
        if not unsatisfied:
            return
        cls = B if len(unsatisfied) == len(old) else P
        self._emit(
            "security-requirement-changed",
            f"{op.label}: authentication alternative(s) no longer accepted: {_describe_security(unsatisfied)}; "
            f"now: {_describe_security(new)}.",
            change_class=cls,
            op=op,
            pointer=pointer,
            evidence={"before": old, "after": new},
        )

    def _compare_security_schemes(self, base_ops: Sequence[Operation]) -> None:
        used: set[str] = set()
        for op in base_ops:
            for alt in self.base.effective_security(op):
                used.update(alt)
        old_defs, new_defs = _schemes(self.base), _schemes(self.target)
        for name in sorted(used):
            old, new = old_defs.get(name), new_defs.get(name)
            pointer = f"/components/securitySchemes/{escape_token(name)}"
            if old is None:
                continue
            if new is None:
                self._emit(
                    "security-scheme-changed",
                    f"Security scheme {name!r} was removed.",
                    pointer=pointer,
                    evidence={"scheme": name},
                )
                continue
            for key in ("type", "scheme", "in", "name"):
                if old.get(key) != new.get(key):
                    self._emit(
                        "security-scheme-changed",
                        f"Security scheme {name!r}: {key} changed from {old.get(key)!r} to {new.get(key)!r}.",
                        pointer=pointer,
                        evidence={"scheme": name, "field": key},
                    )
            for url in _flow_urls(old).items():
                if url[1] != _flow_urls(new).get(url[0]):
                    self._emit(
                        "security-scheme-changed",
                        f"Security scheme {name!r}: {url[0]} changed from {url[1]!r} "
                        f"to {_flow_urls(new).get(url[0])!r}.",
                        change_class=P,
                        pointer=pointer,
                        evidence={"scheme": name, "field": url[0]},
                    )


def _schemes(doc: OpenAPIDocument) -> dict[str, dict[str, Any]]:
    components = doc.data.get("components")
    schemes = components.get("securitySchemes") if isinstance(components, dict) else None
    return {k: v for k, v in schemes.items() if isinstance(v, dict)} if isinstance(schemes, dict) else {}


def _flow_urls(scheme: dict[str, Any]) -> dict[str, Any]:
    urls: dict[str, Any] = {}
    flows = scheme.get("flows")
    if isinstance(flows, dict):
        for flow_name, flow in flows.items():
            if isinstance(flow, dict):
                for key in ("authorizationUrl", "tokenUrl", "refreshUrl"):
                    if key in flow:
                        urls[f"{flow_name}.{key}"] = flow[key]
    if "openIdConnectUrl" in scheme:
        urls["openIdConnectUrl"] = scheme["openIdConnectUrl"]
    return urls


def _accepts(candidate: dict[str, list[str]], alt: dict[str, list[str]]) -> bool:
    """True if a client holding ``alt``'s credentials satisfies ``candidate``."""
    return all(name in alt and set(scopes) <= set(alt[name]) for name, scopes in candidate.items())


def _describe_security(alternatives: list[dict[str, list[str]]]) -> str:
    return " | ".join(" + ".join(f"{n}[{','.join(s)}]" if s else n for n, s in alt.items()) for alt in alternatives)


def compare_documents(base: OpenAPIDocument, target: OpenAPIDocument, config: Config) -> tuple[list[Finding], int]:
    """Compare two documents; returns ``(findings, operations_compared)``."""
    comparator = ContractComparator(base, target, config)
    findings = comparator.run()
    return findings, comparator.operations_compared


__all__ = ["ContractComparator", "compare_documents"]
