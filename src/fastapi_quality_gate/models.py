"""Core data model: severities, findings, rule metadata and reports.

Everything in this module is plain, immutable data with no behaviour that
depends on the rest of the package, so reporters, rules and integrations can
all import it without cycles.
"""

from __future__ import annotations

import enum
import hashlib
from collections import Counter
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
from datetime import datetime
from typing import Any

from fastapi_quality_gate.errors import ConfigError


class Severity(enum.IntEnum):
    """How much a finding matters.  Ordered, so ``HIGH > MEDIUM`` works."""

    INFO = 0
    LOW = 1
    MEDIUM = 2
    HIGH = 3
    CRITICAL = 4

    @classmethod
    def parse(cls, value: str) -> Severity:
        """Parse a case-insensitive severity name."""
        try:
            return cls[value.strip().upper()]
        except KeyError:
            names = ", ".join(s.name.lower() for s in cls)
            raise ConfigError(f"unknown severity {value!r}; expected one of: {names}") from None


class FindingKind(str, enum.Enum):
    """How certain a finding is, and where its authority comes from."""

    DEFECT = "defect"
    """Provable from the analysed artefact alone."""
    POLICY_VIOLATION = "policy-violation"
    """Violates a policy the *user* configured."""
    WARNING = "warning"
    """Likely a problem; context may justify it."""
    RECOMMENDATION = "recommendation"
    """Would improve quality; nothing is wrong."""
    UNVERIFIABLE = "unverifiable"
    """Cannot be proven or disproven by static analysis."""
    CHANGE = "change"
    """A difference between two contracts (``fqg compare``)."""


class Category(str, enum.Enum):
    """Broad area a rule belongs to."""

    STRUCTURE = "structure"
    QUALITY = "quality"
    SECURITY = "security"
    CONTRACT = "contract"


class ChangeClass(str, enum.Enum):
    """Compatibility class of a contract change."""

    BREAKING = "breaking"
    POTENTIALLY_BREAKING = "potentially-breaking"
    NON_BREAKING = "non-breaking"


class Scope(str, enum.Enum):
    """What a rule iterates over; used to count performed checks."""

    DOCUMENT = "document"
    OPERATION = "operation"
    SCHEMA = "schema"
    APP = "app"
    CONTRACT = "contract"


@dataclass(frozen=True)
class OptionSpec:
    """Declaration of a rule option (validated when configuration loads)."""

    type: str  # one of: "bool", "int", "str", "list[str]"
    default: Any
    description: str


@dataclass(frozen=True)
class RuleMeta:
    """Stable, documented description of a rule or contract-change type."""

    id: str
    slug: str
    name: str
    description: str
    category: Category
    default_severity: Severity
    default_kind: FindingKind
    explanation: str
    suggestion: str
    scope: Scope = Scope.DOCUMENT
    default_enabled: bool = True
    requires_app: bool = False
    change_class: ChangeClass | None = None
    options: Mapping[str, OptionSpec] = field(default_factory=dict)


@dataclass(frozen=True)
class Location:
    """Where a finding applies.  Every field is optional."""

    pointer: str | None = None
    """JSON Pointer into the OpenAPI document (``/paths/~1users/get``)."""
    method: str | None = None
    path: str | None = None
    file: str | None = None
    line: int | None = None
    column: int | None = None
    handler: str | None = None
    """Dotted name of the Python handler (``--app`` mode only)."""

    def operation_label(self) -> str | None:
        """Return ``"GET /users"`` when method and path are known."""
        if self.method and self.path:
            return f"{self.method.upper()} {self.path}"
        return self.path


@dataclass(frozen=True)
class Suppression:
    """Why a finding was excluded from the active results."""

    reason: str
    source: str = "config"


@dataclass(frozen=True)
class Finding:
    """One result produced by a rule or a contract comparison."""

    rule_id: str
    slug: str
    severity: Severity
    kind: FindingKind
    category: Category
    message: str
    location: Location = field(default_factory=Location)
    evidence: Mapping[str, Any] = field(default_factory=dict)
    explanation: str = ""
    suggestion: str = ""
    change_class: ChangeClass | None = None
    suppression: Suppression | None = None

    @property
    def fingerprint(self) -> str:
        """Stable identifier of this finding across runs (for baselines/SARIF)."""
        loc = self.location
        raw = "|".join((self.rule_id, loc.method or "", loc.path or "", loc.pointer or "", self.message))
        return hashlib.sha256(raw.encode("utf-8")).hexdigest()[:32]


@dataclass(frozen=True)
class SkippedRule:
    """A rule that did not run, and why."""

    id: str
    slug: str
    reason: str


@dataclass(frozen=True)
class TargetInfo:
    """What was analysed."""

    kind: str  # "openapi-file", "openapi-object", "fastapi-app"
    name: str
    title: str | None = None
    api_version: str | None = None
    openapi_version: str | None = None
    file: str | None = None


@dataclass(frozen=True)
class Report:
    """Complete result of one analysis or comparison."""

    tool_name: str
    tool_version: str
    generated_at: datetime
    mode: str  # "check" or "compare"
    target: TargetInfo
    findings: tuple[Finding, ...]
    suppressed: tuple[Finding, ...] = ()
    rules_executed: tuple[RuleMeta, ...] = ()
    rules_skipped: tuple[SkippedRule, ...] = ()
    checks_performed: int = 0
    filtered_below_min_severity: int = 0
    base: TargetInfo | None = None
    notes: tuple[str, ...] = ()

    def count_by_severity(self) -> dict[str, int]:
        """Return a count for *every* severity (zeros included)."""
        counts = Counter(f.severity for f in self.findings)
        return {s.name: counts.get(s, 0) for s in sorted(Severity, reverse=True)}

    def count_by_kind(self) -> dict[str, int]:
        """Return counts per :class:`FindingKind` that occurs."""
        counts = Counter(f.kind.value for f in self.findings)
        return dict(sorted(counts.items()))

    def count_by_change_class(self) -> dict[str, int]:
        """Return counts for every :class:`ChangeClass` (zeros included)."""
        counts = Counter(f.change_class for f in self.findings if f.change_class)
        return {c.value: counts.get(c, 0) for c in ChangeClass}

    def max_severity(self) -> Severity | None:
        """Return the highest severity present, or ``None`` when clean."""
        return max((f.severity for f in self.findings), default=None)

    def violations(self, fail_on: Severity | None) -> Sequence[Finding]:
        """Findings at or above ``fail_on``.  ``None`` means "never fail"."""
        if fail_on is None:
            return ()
        return [f for f in self.findings if f.severity >= fail_on]

    def exit_code(self, fail_on: Severity | None) -> int:
        """Return 0 when the gate passes and 1 when violations were found."""
        return 1 if self.violations(fail_on) else 0
