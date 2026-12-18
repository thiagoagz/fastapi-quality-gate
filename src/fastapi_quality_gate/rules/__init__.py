"""Built-in rules and the explicit rule registry."""

from __future__ import annotations

from collections.abc import Iterable, Mapping

from fastapi_quality_gate.contract.catalog import CHANGE_TYPES
from fastapi_quality_gate.errors import ConfigError
from fastapi_quality_gate.models import RuleMeta
from fastapi_quality_gate.rules.app import (
    DebugEnabled,
    MountedAppNotAnalyzed,
    PermissiveCors,
    RouteNotInSchema,
    ShadowedRoute,
)
from fastapi_quality_gate.rules.base import Rule, validate_meta
from fastapi_quality_gate.rules.quality import (
    AmbiguousPathTemplates,
    AmbiguousRequestBody,
    DuplicateOperationId,
    HttpMethodPolicy,
    InconsistentSchema,
    MissingDescription,
    MissingResponseSchema,
    MissingSummary,
    PathParameterMismatch,
    UnstableOperationId,
)
from fastapi_quality_gate.rules.security import (
    InsecureTransport,
    SecurityResponsesUndocumented,
    SensitiveQueryParameter,
    SensitiveSchemaFields,
    UnauthenticatedOperation,
    UndefinedSecurityScheme,
)
from fastapi_quality_gate.rules.structure import (
    ExternalRefNotFollowed,
    InvalidStructure,
    UnresolvedRef,
    UnsupportedVersion,
)

BUILTIN_RULE_CLASSES: tuple[type[Rule], ...] = (
    InvalidStructure,
    UnresolvedRef,
    UnsupportedVersion,
    ExternalRefNotFollowed,
    DuplicateOperationId,
    AmbiguousPathTemplates,
    PathParameterMismatch,
    UnstableOperationId,
    AmbiguousRequestBody,
    HttpMethodPolicy,
    MissingResponseSchema,
    InconsistentSchema,
    MissingDescription,
    MissingSummary,
    RouteNotInSchema,
    MountedAppNotAnalyzed,
    ShadowedRoute,
    UndefinedSecurityScheme,
    UnauthenticatedOperation,
    SensitiveSchemaFields,
    SensitiveQueryParameter,
    InsecureTransport,
    SecurityResponsesUndocumented,
    PermissiveCors,
    DebugEnabled,
)


def builtin_rules() -> list[Rule]:
    """Instantiate every built-in document/app rule."""
    return [cls() for cls in BUILTIN_RULE_CLASSES]


def all_metas(extra_rules: Iterable[Rule] = ()) -> dict[str, RuleMeta]:
    """Return ``slug -> RuleMeta`` for every rule and contract-change type.

    Raises :class:`ConfigError` on duplicate ids or slugs, so that identifiers
    stay unambiguous even with custom rules.
    """
    metas: dict[str, RuleMeta] = {}
    seen_ids: set[str] = set()
    builtin_ids = {cls.meta.id for cls in BUILTIN_RULE_CLASSES} | {m.id for m in CHANGE_TYPES.values()}
    candidates: list[tuple[RuleMeta, bool]] = [(cls.meta, True) for cls in BUILTIN_RULE_CLASSES]
    candidates += [(meta, True) for meta in CHANGE_TYPES.values()]
    candidates += [(rule.meta, False) for rule in extra_rules]
    for meta, builtin in candidates:
        validate_meta(meta, builtin=builtin)
        if meta.slug in metas or meta.id in seen_ids or (not builtin and meta.id in builtin_ids):
            raise ConfigError(f"duplicate rule identifier: {meta.id} / {meta.slug}")
        metas[meta.slug] = meta
        seen_ids.add(meta.id)
    return metas


def metas_by_slug() -> Mapping[str, RuleMeta]:
    """Metadata of the built-in rules and change types."""
    return all_metas()


__all__ = [
    "BUILTIN_RULE_CLASSES",
    "Rule",
    "all_metas",
    "builtin_rules",
    "metas_by_slug",
]
