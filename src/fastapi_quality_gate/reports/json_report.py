"""Machine-readable JSON report with a documented, versioned schema.

The schema ships with the package as ``report.schema.json`` (see
``fqg schema``).  ``schema_version`` is bumped on incompatible changes only;
consumers must ignore unknown properties because minor releases may add some.
"""

from __future__ import annotations

import json
from dataclasses import asdict
from importlib import resources
from typing import Any

from fastapi_quality_gate.models import Finding, Report, Severity, TargetInfo

SCHEMA_VERSION = "1"
DISCLAIMER = (
    "Static analysis of a contract. A declared security scheme is a claim, not proof of "
    "enforcement, and the absence of findings is not a security guarantee. This report does "
    "not replace a penetration test or a security audit."
)


def _location(finding: Finding) -> dict[str, Any]:
    return asdict(finding.location)


def finding_to_dict(finding: Finding) -> dict[str, Any]:
    """Serialise one finding."""
    return {
        "rule_id": finding.rule_id,
        "slug": finding.slug,
        "severity": finding.severity.name,
        "kind": finding.kind.value,
        "category": finding.category.value,
        "change_class": finding.change_class.value if finding.change_class else None,
        "message": finding.message,
        "location": _location(finding),
        "evidence": dict(finding.evidence),
        "explanation": finding.explanation,
        "suggestion": finding.suggestion,
        "fingerprint": finding.fingerprint,
        "suppression": asdict(finding.suppression) if finding.suppression else None,
    }


def _target(target: TargetInfo | None) -> dict[str, Any] | None:
    return None if target is None else asdict(target)


def report_to_dict(report: Report, *, fail_on: Severity | None) -> dict[str, Any]:
    """Convert a :class:`Report` into the JSON-compatible dictionary."""
    violations = report.violations(fail_on)
    max_severity = report.max_severity()
    return {
        "schema_version": SCHEMA_VERSION,
        "tool": {"name": report.tool_name, "version": report.tool_version},
        "generated_at": report.generated_at.strftime("%Y-%m-%dT%H:%M:%SZ"),
        "mode": report.mode,
        "target": _target(report.target),
        "base": _target(report.base),
        "summary": {
            "checks_performed": report.checks_performed,
            "rules_executed": len(report.rules_executed),
            "rules_skipped": len(report.rules_skipped),
            "findings_total": len(report.findings),
            "suppressed_total": len(report.suppressed),
            "filtered_below_min_severity": report.filtered_below_min_severity,
            "max_severity": max_severity.name if max_severity is not None else None,
            "by_severity": report.count_by_severity(),
            "by_kind": report.count_by_kind(),
            "by_change_class": report.count_by_change_class(),
        },
        "gate": {
            "fail_on": fail_on.name if fail_on is not None else None,
            "passed": not violations,
            "violations": len(violations),
        },
        "findings": [finding_to_dict(f) for f in report.findings],
        "suppressed": [finding_to_dict(f) for f in report.suppressed],
        "rules": {
            "executed": [
                {
                    "id": m.id,
                    "slug": m.slug,
                    "name": m.name,
                    "category": m.category.value,
                    "default_severity": m.default_severity.name,
                }
                for m in report.rules_executed
            ],
            "skipped": [{"id": s.id, "slug": s.slug, "reason": s.reason} for s in report.rules_skipped],
        },
        "notes": list(report.notes),
        "disclaimer": DISCLAIMER,
    }


def render_json(report: Report, *, fail_on: Severity | None) -> str:
    """Render ``report`` as pretty-printed, ASCII-safe JSON."""
    return json.dumps(report_to_dict(report, fail_on=fail_on), indent=2, ensure_ascii=True, default=str) + "\n"


def schema_text() -> str:
    """Return the JSON Schema of the report as text."""
    return resources.files("fastapi_quality_gate.reports").joinpath("report.schema.json").read_text(encoding="utf-8")
