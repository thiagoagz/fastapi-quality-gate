"""Semantic comparison of two Schema Objects.

The comparison is **directional**.  A schema in a *request* describes what the
server accepts, so it may only get more permissive; a schema in a *response*
describes what the server produces, so it may only get more restrictive.
Whenever the effect cannot be decided statically the result is classified
``potentially-breaking`` rather than claiming certainty.

Implementation notes:

* ``$ref`` is resolved in each document; ``allOf`` is flattened where possible.
* ``type: [x, "null"]``, ``nullable: true`` and ``anyOf: [x, {"type": "null"}]`` are
  normalised to one representation (Pydantic emits the last form).
* Results are cached per ``(base pointer, target pointer, role)`` and cycles
  are cut with a coinductive assumption, so recursive models terminate and
  shared schemas are compared once.
"""

from __future__ import annotations

import enum
import json
from dataclasses import dataclass, field
from typing import Any

from fastapi_quality_gate.document import OpenAPIDocument
from fastapi_quality_gate.models import ChangeClass
from fastapi_quality_gate.sourcemap import escape_token

B, P, N = ChangeClass.BREAKING, ChangeClass.POTENTIALLY_BREAKING, ChangeClass.NON_BREAKING
_RANK = {N: 0, P: 1, B: 2}
_MISSING = object()
_MAX_DEPTH = 60
_LOWER = ("minimum", "exclusiveMinimum", "minLength", "minItems", "minProperties")
_UPPER = ("maximum", "exclusiveMaximum", "maxLength", "maxItems", "maxProperties")


class Role(enum.Enum):
    """Direction of data flow the schema describes."""

    REQUEST = "request"
    RESPONSE = "response"


@dataclass(frozen=True)
class SchemaChange:
    """One difference between two schemas, relative to the compared roots."""

    slug: str
    change_class: ChangeClass
    message: str
    path: str = ""
    base_pointer: str | None = None
    target_pointer: str | None = None
    evidence: dict[str, Any] = field(default_factory=dict)

    def prefixed(self, prefix: str) -> SchemaChange:
        """Return a copy whose ``path`` is nested under ``prefix``."""
        joined = f"{prefix}.{self.path}" if self.path else prefix
        return SchemaChange(
            self.slug, self.change_class, self.message, joined, self.base_pointer, self.target_pointer, self.evidence
        )


def worst(changes: list[SchemaChange]) -> ChangeClass:
    """Most severe compatibility class in ``changes`` (non-breaking if empty)."""
    return max((c.change_class for c in changes), key=_RANK.__getitem__, default=N)


@dataclass
class _Norm:
    types: frozenset[str] | None = None
    nullable: bool = False
    enum: list[str] | None = None
    fmt: str | None = None
    props: dict[str, tuple[Any, str]] = field(default_factory=dict)
    required: frozenset[str] = frozenset()
    additional: Any = _MISSING
    items: tuple[Any, str] | None = None
    branches: list[tuple[Any, str]] | None = None
    constraints: dict[str, Any] = field(default_factory=dict)
    default: Any = _MISSING
    opaque: bool = False


def _canon(value: Any) -> str:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), default=str)


def _covers(wide: frozenset[str], narrow: frozenset[str]) -> bool:
    """True if every type in ``narrow`` is accepted by ``wide`` (integer is a number)."""
    return all(t in wide or (t == "integer" and "number" in wide) for t in narrow)


def _is_null_schema(node: Any) -> bool:
    if not isinstance(node, dict):
        return False
    if node.get("type") == "null":
        return True
    return node.get("enum") == [None] or ("const" in node and node["const"] is None)


def _fmt_types(types: frozenset[str] | None) -> str:
    return "any" if types is None else "|".join(sorted(types))


class SchemaComparator:
    """Compares schemas of a base and a target document."""

    def __init__(self, base: OpenAPIDocument, target: OpenAPIDocument) -> None:
        self.base = base
        self.target = target
        self._cache: dict[tuple[str | None, str | None, Role], list[SchemaChange]] = {}
        self._active: set[tuple[str | None, str | None, Role]] = set()
        self._depth = 0

    # ------------------------------------------------------------------ API
    def compare(self, old: Any, new: Any, role: Role, old_ptr: str | None, new_ptr: str | None) -> list[SchemaChange]:
        """Compare two schema nodes (``$ref`` allowed) for the given ``role``."""
        if old is None:
            old, old_ptr = {}, "<any>"
        if new is None:
            new, new_ptr = {}, "<any>"
        old, old_ptr = self.base.resolve(old, old_ptr)
        new, new_ptr = self.target.resolve(new, new_ptr)
        if old is None or new is None:
            return []  # dangling references are reported by FQG002, not here
        key = (old_ptr, new_ptr, role)
        if key in self._cache:
            return self._cache[key]
        if key in self._active:
            return []  # recursive model: assume compatible while it is being compared
        if self._depth >= _MAX_DEPTH:
            return [
                SchemaChange(
                    "schema-alternatives-changed", P, "schema nesting is too deep to compare", "", old_ptr, new_ptr
                )
            ]
        self._active.add(key)
        self._depth += 1
        try:
            result = self._compare(old, new, role, old_ptr, new_ptr)
        finally:
            self._depth -= 1
            self._active.discard(key)
        self._cache[key] = result
        return result

    # ----------------------------------------------------------- normalise
    def _flatten(
        self, doc: OpenAPIDocument, node: Any, ptr: str | None, seen: set[str | None], depth: int = 0
    ) -> tuple[dict[str, Any], dict[str, str | None], bool]:
        """Merge ``allOf`` members into one dict; returns (merged, origin pointers, opaque)."""
        node, ptr = doc.resolve(node, ptr)
        merged: dict[str, Any] = {}
        origin: dict[str, str | None] = {}
        opaque = False
        if not isinstance(node, dict):
            return merged, origin, False
        for key, value in node.items():
            if key == "allOf":
                continue
            merged[key] = value
            origin[key] = ptr
        members = node.get("allOf")
        if isinstance(members, list):
            if depth > 8 or ptr in seen:
                return merged, origin, True
            seen = seen | {ptr}
            for index, member in enumerate(members):
                sub, sub_origin, sub_opaque = self._flatten(doc, member, f"{ptr}/allOf/{index}", seen, depth + 1)
                opaque = opaque or sub_opaque
                for key, value in sub.items():
                    if key == "properties" and isinstance(value, dict):
                        mine = merged.setdefault("properties", {})
                        origin.setdefault("properties", sub_origin.get("properties"))
                        for name, schema in value.items():
                            if name in mine and mine[name] != schema:
                                opaque = True
                            mine.setdefault(name, schema)
                        merged.setdefault("__prop_origin", {}).update({n: sub_origin.get("properties") for n in value})
                    elif key == "required" and isinstance(value, list):
                        merged["required"] = [*merged.get("required", []), *value]
                    elif key in {"anyOf", "oneOf"} and key in merged:
                        opaque = True
                    else:
                        merged.setdefault(key, value)
                        origin.setdefault(key, sub_origin.get(key))
        return merged, origin, opaque

    def _normalize(self, doc: OpenAPIDocument, node: Any, ptr: str | None) -> _Norm:
        merged, origin, opaque = self._flatten(doc, node, ptr, set())
        norm = _Norm(opaque=opaque)
        raw_type = merged.get("type")
        types: set[str] | None = None
        if isinstance(raw_type, str):
            types = {raw_type}
        elif isinstance(raw_type, list):
            types = {t for t in raw_type if isinstance(t, str)}
        elif any(k in merged for k in ("properties", "additionalProperties", "required")):
            types = {"object"}
        elif any(k in merged for k in ("items", "prefixItems")):
            types = {"array"}
        if merged.get("nullable") is True:
            norm.nullable = True
        if types and "null" in types and len(types) > 1:
            types.discard("null")
            norm.nullable = True
        # Alternatives (anyOf/oneOf), with the Optional pattern stripped out.
        for keyword in ("anyOf", "oneOf"):
            alternatives = merged.get(keyword)
            if not isinstance(alternatives, list):
                continue
            if norm.branches is not None:
                norm.opaque = True
                continue
            origin_ptr = origin.get(keyword, ptr)
            kept: list[tuple[Any, str]] = []
            for index, alt in enumerate(alternatives):
                resolved, _ = doc.resolve(alt, None)
                if _is_null_schema(resolved):
                    norm.nullable = True
                else:
                    kept.append((alt, f"{origin_ptr}/{keyword}/{index}"))
            if len(kept) == 1 and types is None and not any(k in merged for k in ("properties", "items", "enum")):
                inner = self._normalize(doc, kept[0][0], kept[0][1])
                inner.nullable = inner.nullable or norm.nullable
                inner.default = merged.get("default", inner.default) if "default" in merged else inner.default
                return inner
            norm.branches = kept
        norm.types = frozenset(types) if types else None
        values = merged.get("enum")
        if isinstance(values, list):
            norm.enum = sorted(_canon(v) for v in values)
        elif "const" in merged:
            norm.enum = [_canon(merged["const"])]
        if isinstance(merged.get("format"), str):
            norm.fmt = merged["format"]
        props = merged.get("properties")
        prop_origin = merged.get("__prop_origin", {})
        if isinstance(props, dict):
            for name, schema in props.items():
                base_ptr = prop_origin.get(name) or origin.get("properties") or f"{ptr}/properties"
                norm.props[str(name)] = (schema, f"{base_ptr}/{escape_token(str(name))}")
        required = merged.get("required")
        if isinstance(required, list):
            norm.required = frozenset(r for r in required if isinstance(r, str))
        norm.additional = merged.get("additionalProperties", _MISSING)
        items = merged.get("items")
        if isinstance(items, dict):
            norm.items = (items, f"{origin.get('items', ptr)}/items")
        for key in (*_LOWER, *_UPPER, "multipleOf"):
            value = merged.get(key)
            if isinstance(value, (int, float)) and not isinstance(value, bool):
                norm.constraints[key] = value
        for key in ("pattern", "uniqueItems"):
            if key in merged:
                norm.constraints[key] = merged[key]
        norm.default = merged.get("default", _MISSING)
        return norm

    # -------------------------------------------------------------- compare
    def _compare(self, old: Any, new: Any, role: Role, old_ptr: str | None, new_ptr: str | None) -> list[SchemaChange]:
        o = self._normalize(self.base, old, old_ptr)
        n = self._normalize(self.target, new, new_ptr)
        if o.opaque or n.opaque:
            if old == new:
                return []
            return [
                SchemaChange(
                    "schema-alternatives-changed",
                    P,
                    "schema composition (allOf/anyOf/oneOf) differs and cannot be compared precisely",
                    "",
                    old_ptr,
                    new_ptr,
                )
            ]
        out: list[SchemaChange] = []
        ctx = _Ctx(role, old_ptr, new_ptr, out)
        self._nullability(o, n, ctx)
        if o.branches is not None or n.branches is not None:
            self._branches(o, n, old, new, ctx)
            return out
        if not self._types(o, n, ctx):
            return out
        self._enum(o, n, ctx)
        self._format(o, n, ctx)
        self._constraints(o, n, ctx)
        self._object(o, n, ctx)
        self._items(o, n, ctx)
        if o.default is not _MISSING and n.default is not _MISSING and _canon(o.default) != _canon(n.default):
            ctx.add("schema-default-changed", P, f"default changed from {_short(o.default)} to {_short(n.default)}")
        return out

    def _nullability(self, o: _Norm, n: _Norm, ctx: _Ctx) -> None:
        if o.nullable == n.nullable:
            return
        became_nullable = n.nullable
        if ctx.role is Role.REQUEST:
            cls = N if became_nullable else B
        else:
            cls = B if became_nullable else N
        ctx.add("schema-nullability-changed", cls, "now accepts null" if became_nullable else "no longer accepts null")

    def _types(self, o: _Norm, n: _Norm, ctx: _Ctx) -> bool:
        """Compare types; return ``True`` only if the structure can be compared further."""
        if o.types == n.types:
            return True
        widened = n.types is None or (o.types is not None and _covers(n.types, o.types))
        narrowed = o.types is None or (n.types is not None and _covers(o.types, n.types))
        if widened and not narrowed:
            cls = N if ctx.role is Role.REQUEST else B
        elif narrowed and not widened:
            cls = B if ctx.role is Role.REQUEST else N
        else:
            cls = B
        ctx.add(
            "schema-type-changed",
            cls,
            f"type changed from {_fmt_types(o.types)} to {_fmt_types(n.types)}",
            evidence={"before": _fmt_types(o.types), "after": _fmt_types(n.types)},
        )
        return False

    def _enum(self, o: _Norm, n: _Norm, ctx: _Ctx) -> None:
        if o.enum == n.enum:
            return
        request = ctx.role is Role.REQUEST
        if o.enum is None and n.enum is not None:
            ctx.add("schema-enum-changed", B if request else N, "values are now restricted to an enum")
            return
        if o.enum is not None and n.enum is None:
            ctx.add("schema-enum-changed", N if request else P, "the enum restriction was removed")
            return
        assert o.enum is not None
        assert n.enum is not None
        removed = sorted(set(o.enum) - set(n.enum))
        added = sorted(set(n.enum) - set(o.enum))
        if removed:
            ctx.add(
                "schema-enum-changed",
                B if request else N,
                f"enum value(s) removed: {', '.join(removed)}",
                evidence={"removed": removed},
            )
        if added:
            ctx.add(
                "schema-enum-changed",
                N if request else P,
                f"enum value(s) added: {', '.join(added)}",
                evidence={"added": added},
            )

    def _format(self, o: _Norm, n: _Norm, ctx: _Ctx) -> None:
        if o.fmt == n.fmt:
            return
        request = ctx.role is Role.REQUEST
        if o.fmt is None:
            cls = P if request else N
        elif n.fmt is None:
            cls = N if request else P
        else:
            cls = P
        ctx.add(
            "schema-format-changed",
            cls,
            f"format changed from {o.fmt or 'none'} to {n.fmt or 'none'}",
            evidence={"before": o.fmt, "after": n.fmt},
        )

    def _constraints(self, o: _Norm, n: _Norm, ctx: _Ctx) -> None:
        request = ctx.role is Role.REQUEST
        for key in (*_LOWER, *_UPPER):
            before, after = o.constraints.get(key), n.constraints.get(key)
            if before == after:
                continue
            if before is None:
                tighter = True
            elif after is None:
                tighter = False
            else:
                tighter = after > before if key in _LOWER else after < before
            cls = (B if tighter else N) if request else (N if tighter else P)
            ctx.add(
                "schema-constraint-changed",
                cls,
                f"{key} changed from {before} to {after}",
                evidence={"constraint": key, "before": before, "after": after},
            )
        for key in ("multipleOf", "pattern"):
            before, after = o.constraints.get(key), n.constraints.get(key)
            if before != after:
                cls = N if (request and after is None) else P
                ctx.add(
                    "schema-constraint-changed",
                    cls,
                    f"{key} changed from {before!r} to {after!r}",
                    evidence={"constraint": key, "before": before, "after": after},
                )
        before_u, after_u = bool(o.constraints.get("uniqueItems")), bool(n.constraints.get("uniqueItems"))
        if before_u != after_u:
            tighter = after_u
            cls = (B if tighter else N) if request else (N if tighter else P)
            ctx.add(
                "schema-constraint-changed",
                cls,
                f"uniqueItems changed from {before_u} to {after_u}",
                evidence={"constraint": "uniqueItems", "before": before_u, "after": after_u},
            )

    def _object(self, o: _Norm, n: _Norm, ctx: _Ctx) -> None:
        request = ctx.role is Role.REQUEST
        closed_new = n.additional is False
        for name in dict.fromkeys([*o.props, *n.props]):
            in_old, in_new = name in o.props, name in n.props
            old_schema, old_ptr = o.props.get(name, (None, None))
            new_schema, new_ptr = n.props.get(name, (None, None))
            if in_old and not in_new:
                if self._flag(self.base, old_schema, "readOnly" if request else "writeOnly"):
                    continue
                if request:
                    cls = B if closed_new else P
                else:
                    cls = B if name in o.required else P
                ctx.add(
                    "schema-property-removed",
                    cls,
                    f"property {name!r} was removed",
                    f"properties.{name}",
                    old_ptr,
                    None,
                    {"property": name},
                )
            elif in_new and not in_old:
                if self._flag(self.target, new_schema, "readOnly" if request else "writeOnly"):
                    continue
                cls = B if (request and name in n.required) else N
                ctx.add(
                    "schema-property-added",
                    cls,
                    f"{'required ' if name in n.required else ''}property {name!r} was added",
                    f"properties.{name}",
                    None,
                    new_ptr,
                    {"property": name, "required": name in n.required},
                )
            else:
                if self._flag(self.target, new_schema, "readOnly" if request else "writeOnly"):
                    continue
                for change in self.compare(old_schema, new_schema, ctx.role, old_ptr, new_ptr):
                    ctx.out.append(change.prefixed(f"properties.{name}"))
                was, now = name in o.required, name in n.required
                if was != now:
                    if request:
                        cls = B if now else N
                    else:
                        cls = N if now else B
                    ctx.add(
                        "schema-requiredness-changed",
                        cls,
                        f"property {name!r} became {'required' if now else 'optional'}",
                        f"properties.{name}",
                        old_ptr,
                        new_ptr,
                        {"property": name, "required": now},
                    )
        old_closed, new_closed = o.additional is False, n.additional is False
        if old_closed != new_closed:
            cls = (P if new_closed else N) if request else (N if new_closed else P)
            ctx.add(
                "schema-additional-properties-changed",
                cls,
                "additionalProperties is now false" if new_closed else "additionalProperties is no longer false",
            )
        elif isinstance(o.additional, dict) and isinstance(n.additional, dict):
            old_p = f"{ctx.old_ptr}/additionalProperties"
            new_p = f"{ctx.new_ptr}/additionalProperties"
            for change in self.compare(o.additional, n.additional, ctx.role, old_p, new_p):
                ctx.out.append(change.prefixed("additionalProperties"))

    def _items(self, o: _Norm, n: _Norm, ctx: _Ctx) -> None:
        if o.items is not None and n.items is not None:
            for change in self.compare(o.items[0], n.items[0], ctx.role, o.items[1], n.items[1]):
                ctx.out.append(change.prefixed("items"))

    def _branches(self, o: _Norm, n: _Norm, old: Any, new: Any, ctx: _Ctx) -> None:
        old_alts = o.branches if o.branches is not None else [(old, ctx.old_ptr or "")]
        new_alts = n.branches if n.branches is not None else [(new, ctx.new_ptr or "")]
        request = ctx.role is Role.REQUEST
        # Request: each OLD alternative must still be accepted. Response: each NEW one must have existed.
        subjects, others = (old_alts, new_alts) if request else (new_alts, old_alts)
        for index, (subject, subject_ptr) in enumerate(subjects):
            best: ChangeClass = B
            for other, other_ptr in others:
                changes = (
                    self.compare(subject, other, ctx.role, subject_ptr, other_ptr)
                    if request
                    else self.compare(other, subject, ctx.role, other_ptr, subject_ptr)
                )
                best = min(best, worst(changes), key=_RANK.__getitem__)
                if best is N:
                    break
            if best is N:
                continue
            label = _describe(self.base if request else self.target, subject)
            if request:
                message = f"alternative {label} is no longer accepted by any variant of the new schema"
            else:
                message = f"alternative {label} is new: it matches none of the previous variants"
            ctx.add(
                "schema-alternatives-changed",
                best,
                message,
                f"alternatives[{index}]",
                subject_ptr if request else None,
                None if request else subject_ptr,
                {"alternative": label},
            )

    @staticmethod
    def _flag(doc: OpenAPIDocument, schema: Any, flag: str) -> bool:
        resolved, _ = doc.resolve(schema, None)
        return isinstance(resolved, dict) and resolved.get(flag) is True


@dataclass
class _Ctx:
    role: Role
    old_ptr: str | None
    new_ptr: str | None
    out: list[SchemaChange]

    def add(
        self,
        slug: str,
        cls: ChangeClass,
        message: str,
        path: str = "",
        old_ptr: str | None = None,
        new_ptr: str | None = None,
        evidence: dict[str, Any] | None = None,
    ) -> None:
        self.out.append(
            SchemaChange(slug, cls, message, path, old_ptr or self.old_ptr, new_ptr or self.new_ptr, evidence or {})
        )


def _short(value: Any) -> str:
    text = _canon(value)
    return text if len(text) <= 40 else text[:37] + "..."


def _describe(doc: OpenAPIDocument, node: Any) -> str:
    if isinstance(node, dict):
        ref = node.get("$ref")
        if isinstance(ref, str):
            return ref.rsplit("/", 1)[-1]
        resolved, _ = doc.resolve(node, None)
        if isinstance(resolved, dict) and isinstance(resolved.get("type"), str):
            return str(resolved["type"])
    return "schema"
