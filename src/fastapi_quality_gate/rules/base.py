"""The rule interface.

A rule is a small class with documented metadata and a pure ``check`` method.
Rules never mutate the document, never perform I/O and never import the
application: everything they may know is in the :class:`AnalysisContext`.

Custom rules are registered **explicitly** with
``QualityGate(extra_rules=[MyRule()])``.  FQG never discovers or loads plugins
on its own.
"""

from __future__ import annotations

import re
from abc import ABC, abstractmethod
from collections.abc import Iterable
from fnmatch import fnmatchcase
from typing import TYPE_CHECKING, ClassVar

from fastapi_quality_gate.errors import ConfigError
from fastapi_quality_gate.models import Finding, OptionSpec, RuleMeta

if TYPE_CHECKING:
    from fastapi_quality_gate.context import AnalysisContext

_BUILTIN_ID = re.compile(r"^FQG\d{3}$")
_CUSTOM_ID = re.compile(r"^[A-Z][A-Z0-9]{1,9}-?\d{1,5}$")
_SLUG = re.compile(r"^[a-z][a-z0-9]*(-[a-z0-9]+)*$")


class Rule(ABC):
    """Base class of all rules."""

    meta: ClassVar[RuleMeta]
    runs_on_unsupported_versions: ClassVar[bool] = False
    """Only structural rules may run on documents that are not OpenAPI 3.0/3.1."""

    @abstractmethod
    def check(self, ctx: AnalysisContext) -> Iterable[Finding]:
        """Yield the findings for the document in ``ctx``."""


def validate_meta(meta: RuleMeta, *, builtin: bool) -> None:
    """Check identifier shape so ids stay stable and unambiguous."""
    pattern = _BUILTIN_ID if builtin else _CUSTOM_ID
    if not pattern.match(meta.id):
        raise ConfigError(f"rule id {meta.id!r} is invalid")
    if not builtin and meta.id.startswith("FQG"):
        raise ConfigError(f"rule id {meta.id!r}: the FQG prefix is reserved for built-in rules")
    if not _SLUG.match(meta.slug):
        raise ConfigError(f"rule slug {meta.slug!r} must be lower-case kebab-case")


def matches_any(value: str, patterns: Iterable[str]) -> bool:
    """Case-sensitive glob match of ``value`` against any of ``patterns``."""
    return any(fnmatchcase(value, pattern) for pattern in patterns)


IGNORE_PATHS = OptionSpec("list[str]", [], "Glob patterns of paths (e.g. '/internal/*') to skip.")
