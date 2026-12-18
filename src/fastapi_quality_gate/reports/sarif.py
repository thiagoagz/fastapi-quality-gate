"""SARIF 2.1.0 report (OASIS Static Analysis Results Interchange Format).

Mapping decisions:

* ``level``: CRITICAL/HIGH -> ``error``, MEDIUM -> ``warning``, LOW/INFO -> ``note``.
* Security rules also carry ``security-severity`` (CVSS-like 0-10), which GitHub
  code scanning uses to bucket alerts.
* Findings suppressed by justified exclusions are *kept* with a ``suppressions``
  entry (kind ``external``) instead of being dropped.
* Findings without a physical location fall back to the analysed file (line 1)
  and are flagged ``locationIsApproximate`` in ``properties``; GitHub requires a
  physical location for annotations.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any
from urllib.parse import quote

from fastapi_quality_gate.models import Category, Finding, Report, RuleMeta, Severity

SARIF_VERSION = "2.1.0"
SARIF_SCHEMA = "https://json.schemastore.org/sarif-2.1.0.json"
_LEVEL = {
    Severity.CRITICAL: "error",
    Severity.HIGH: "error",
    Severity.MEDIUM: "warning",
    Severity.LOW: "note",
    Severity.INFO: "note",
}
_SECURITY_SEVERITY = {
    Severity.CRITICAL: "9.5",
    Severity.HIGH: "8.0",
    Severity.MEDIUM: "5.5",
    Severity.LOW: "3.0",
}


def artifact_uri(path: str, base: Path | None = None) -> str:
    """Return a SARIF artifact URI: relative to ``base`` when inside it, else ``file:///``."""
    resolved = Path(path).resolve()
    root = (base or Path.cwd()).resolve()
    try:
        return quote(resolved.relative_to(root).as_posix())
    except ValueError:
        return resolved.as_uri()


def _rule(meta: RuleMeta) -> dict[str, Any]:
    properties: dict[str, Any] = {"tags": [meta.category.value, "openapi", "fastapi"]}
    if meta.category is Category.SECURITY and meta.default_severity in _SECURITY_SEVERITY:
        properties["security-severity"] = _SECURITY_SEVERITY[meta.default_severity]
    help_text = f"{meta.explanation}\n\nHow to fix: {meta.suggestion}"
    return {
        "id": meta.id,
        "name": meta.slug,
        "shortDescription": {"text": meta.name},
        "fullDescription": {"text": meta.description},
        "help": {"text": help_text, "markdown": f"{meta.explanation}\n\n**How to fix:** {meta.suggestion}"},
        "defaultConfiguration": {"level": _LEVEL[meta.default_severity], "enabled": meta.default_enabled},
        "properties": properties,
    }


def _location(finding: Finding, fallback_file: str | None, base: Path | None) -> dict[str, Any]:
    loc = finding.location
    result: dict[str, Any] = {}
    file = loc.file or fallback_file
    if file:
        region: dict[str, Any] = {"startLine": loc.line or 1}
        if loc.column and loc.line:
            region["startColumn"] = loc.column
        result["physicalLocation"] = {
            "artifactLocation": {"uri": artifact_uri(file, base)},
            "region": region,
        }
    label = loc.operation_label()
    if label:
        result["logicalLocations"] = [{"name": label, "fullyQualifiedName": label, "kind": "resource"}]
    elif loc.handler:
        result["logicalLocations"] = [{"name": loc.handler, "kind": "function"}]
    return result


def _result(finding: Finding, index: dict[str, int], fallback_file: str | None, base: Path | None) -> dict[str, Any]:
    properties: dict[str, Any] = {
        "slug": finding.slug,
        "severity": finding.severity.name,
        "kind": finding.kind.value,
        "suggestion": finding.suggestion,
        "evidence": dict(finding.evidence),
    }
    if finding.change_class:
        properties["changeClass"] = finding.change_class.value
    if finding.location.pointer is not None:
        properties["jsonPointer"] = finding.location.pointer
    if not finding.location.file:
        properties["locationIsApproximate"] = True
    result: dict[str, Any] = {
        "ruleId": finding.rule_id,
        "level": _LEVEL[finding.severity],
        "message": {"text": finding.message},
        "partialFingerprints": {"fqgFingerprint/v1": finding.fingerprint},
        "properties": properties,
    }
    if finding.rule_id in index:
        result["ruleIndex"] = index[finding.rule_id]
    location = _location(finding, fallback_file, base)
    if location:
        result["locations"] = [location]
    if finding.suppression:
        result["suppressions"] = [
            {"kind": "external", "status": "accepted", "justification": finding.suppression.reason}
        ]
    return result


def report_to_sarif(report: Report, *, base_dir: Path | None = None) -> dict[str, Any]:
    """Convert ``report`` to a SARIF 2.1.0 log (as a dictionary)."""
    metas = {m.id: m for m in report.rules_executed}
    all_findings = [*report.findings, *report.suppressed]
    # Rules referenced by findings must be present even if the caller trimmed rules_executed.
    ordered = sorted(metas.values(), key=lambda m: m.id)
    rules = [_rule(m) for m in ordered]
    index = {m.id: i for i, m in enumerate(ordered)}
    fallback = report.target.file
    results = [_result(f, index, fallback, base_dir) for f in all_findings]
    uris = sorted(
        {
            r["locations"][0]["physicalLocation"]["artifactLocation"]["uri"]
            for r in results
            if r.get("locations") and "physicalLocation" in r["locations"][0]
        }
    )
    return {
        "$schema": SARIF_SCHEMA,
        "version": SARIF_VERSION,
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": report.tool_name,
                        "semanticVersion": report.tool_version,
                        "version": report.tool_version,
                        "rules": rules,
                    }
                },
                "invocations": [
                    {
                        "executionSuccessful": True,
                        "endTimeUtc": report.generated_at.strftime("%Y-%m-%dT%H:%M:%SZ"),
                    }
                ],
                "artifacts": [{"location": {"uri": uri}} for uri in uris],
                "results": results,
            }
        ],
    }


def render_sarif(report: Report, *, base_dir: Path | None = None) -> str:
    """Render ``report`` as SARIF 2.1.0 JSON text."""
    return json.dumps(report_to_sarif(report, base_dir=base_dir), indent=2, ensure_ascii=True, default=str) + "\n"
