"""Add an organisation-specific rule without touching FQG's core.

Custom rules are registered *explicitly*; FQG never discovers or loads plugins on its own.

    python examples/custom_rule.py
"""

from __future__ import annotations

import sys
from collections.abc import Iterable

from fastapi_quality_gate import (
    Category,
    Finding,
    FindingKind,
    QualityGate,
    Rule,
    RuleMeta,
    Severity,
    parse_config,
)
from fastapi_quality_gate.context import AnalysisContext
from fastapi_quality_gate.models import Scope
from fastapi_quality_gate.rules import all_metas


class RequireTags(Rule):
    """Every operation must carry at least one tag (our docs portal groups by tag)."""

    meta = RuleMeta(
        id="ACME001",  # the FQG prefix is reserved for built-in rules
        slug="require-tags",
        name="Operations must have tags",
        description="Every operation needs at least one tag.",
        category=Category.QUALITY,
        default_severity=Severity.MEDIUM,
        default_kind=FindingKind.POLICY_VIOLATION,
        explanation="The documentation portal groups operations by tag; untagged operations are hidden.",
        suggestion="Pass tags=[...] to the route decorator.",
        scope=Scope.OPERATION,
    )

    def check(self, ctx: AnalysisContext) -> Iterable[Finding]:
        for operation in ctx.document.operations:
            if not operation.node.get("tags"):
                yield ctx.finding(self.meta, f"{operation.label} has no tags.", location=ctx.location(operation))


def main() -> int:
    rules = [RequireTags()]
    config = parse_config({"fail-on": "medium", "rules": {"require-tags": {"severity": "high"}}}, all_metas(rules))
    document = {
        "openapi": "3.1.0",
        "info": {"title": "Demo", "version": "1.0.0"},
        "paths": {"/a": {"get": {"responses": {"200": {"description": "ok"}}}}},
    }
    report = QualityGate(config, extra_rules=rules).analyze_openapi(document)
    for finding in report.findings:
        if finding.rule_id == "ACME001":
            print(finding.severity.name, finding.message)
    return report.exit_code(config.fail_on)


if __name__ == "__main__":
    sys.exit(main())
