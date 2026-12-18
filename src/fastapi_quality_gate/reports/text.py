"""Human-readable terminal report.

Text taken from analysed documents is untrusted: control characters (including
ANSI escape sequences) and bidirectional overrides are neutralised before
printing so a malicious ``operationId`` cannot rewrite the terminal.
"""

from __future__ import annotations

import re
from pathlib import Path

from fastapi_quality_gate.models import ChangeClass, Finding, Report, Severity

_UNSAFE = re.compile(r"[\x00-\x08\x0b-\x1f\x7f-\x9f‎‏‪-‮⁦-⁩]")
_COLORS = {
    Severity.CRITICAL: "1;95",
    Severity.HIGH: "1;31",
    Severity.MEDIUM: "33",
    Severity.LOW: "36",
    Severity.INFO: "2",
}


def sanitize(text: str) -> str:
    r"""Replace control and bidi characters by visible ``\xNN``/``\uNNNN`` escapes."""
    return _UNSAFE.sub(
        lambda m: f"\\x{ord(m.group()):02x}" if ord(m.group()) < 256 else f"\\u{ord(m.group()):04x}", text
    )


def _paint(text: str, code: str, enabled: bool) -> str:
    return f"\033[{code}m{text}\033[0m" if enabled else text


def _display_path(file: str) -> str:
    """Show ``file`` relative to the working directory when it lives below it."""
    try:
        return str(Path(file).resolve().relative_to(Path.cwd().resolve()))
    except (ValueError, OSError):
        return file


def _where(finding: Finding) -> str:
    loc = finding.location
    parts: list[str] = []
    if loc.file:
        position = _display_path(loc.file)
        if loc.line:
            position += f":{loc.line}" + (f":{loc.column}" if loc.column else "")
        parts.append(position)
    label = loc.operation_label()
    if label:
        parts.append(label)
    return sanitize("  ".join(parts)) if parts else "-"


def _evidence(finding: Finding) -> str:
    items = []
    for key, value in finding.evidence.items():
        text = ", ".join(map(str, value)) if isinstance(value, (list, tuple)) else str(value)
        items.append(f"{key}={text}")
    return sanitize("; ".join(items))


def _finding_lines(finding: Finding, color: bool, verbose: bool) -> list[str]:
    severity = _paint(f"{finding.severity.name:<8}", _COLORS[finding.severity], color)
    tag = f"[{finding.kind.value}]" if finding.change_class is None else f"[{finding.change_class.value}]"
    lines = [
        f"{severity} {finding.rule_id} {finding.slug} {tag}",
        f"    {_where(finding)}",
        f"    {sanitize(finding.message)}",
    ]
    if finding.suggestion:
        lines.append(f"    fix: {sanitize(finding.suggestion)}")
    if verbose:
        if finding.evidence:
            lines.append(f"    evidence: {_evidence(finding)}")
        if finding.explanation:
            lines.append(f"    why: {sanitize(finding.explanation)}")
    return lines


def render_text(report: Report, *, fail_on: Severity | None, color: bool = False, verbose: bool = False) -> str:
    """Render ``report`` for a terminal."""
    out: list[str] = []
    title = "contract comparison" if report.mode == "compare" else "analysis"
    out.append(f"FastAPI Quality Gate {report.tool_version} - {title}")
    target = report.target
    described = sanitize(target.name)
    if target.openapi_version:
        described += f" (OpenAPI {sanitize(target.openapi_version)})"
    if report.base is not None:
        out.append(f"Base:   {sanitize(report.base.name)}")
        out.append(f"Target: {described}")
    else:
        out.append(f"Target: {described}")
    if target.title:
        out.append(f"API:    {sanitize(target.title)} {sanitize(target.api_version or '')}".rstrip())
    out.append(f"Date:   {report.generated_at.strftime('%Y-%m-%dT%H:%M:%SZ')}")
    out.append("")
    if report.mode == "compare":
        out.extend(_compare_body(report, color, verbose))
    else:
        if not report.findings:
            out.append("No findings.")
        for finding in report.findings:
            out.extend(_finding_lines(finding, color, verbose))
            out.append("")
    if report.suppressed:
        out.append(f"{len(report.suppressed)} finding(s) suppressed by justified exclusions:")
        for finding in report.suppressed:
            reason = finding.suppression.reason if finding.suppression else ""
            out.append(f"    {finding.rule_id} {_where(finding)} - {sanitize(reason)}")
        out.append("")
    out.extend(f"note: {sanitize(note)}" for note in report.notes)
    skipped = [s for s in report.rules_skipped if s.reason != "disabled"]
    if skipped and report.mode == "check":
        names = ", ".join(s.slug for s in skipped)
        out.append(
            f"skipped rules ({skipped[0].reason}): {names}"
            if len({s.reason for s in skipped}) == 1
            else f"skipped rules: {names}"
        )
    out.append(_summary(report))
    out.append(_gate_line(report, fail_on, color))
    return "\n".join(out) + "\n"


def _compare_body(report: Report, color: bool, verbose: bool) -> list[str]:
    out: list[str] = []
    sections = (
        (ChangeClass.BREAKING, "BREAKING CHANGES"),
        (ChangeClass.POTENTIALLY_BREAKING, "POTENTIALLY BREAKING CHANGES (impact cannot be proven)"),
        (ChangeClass.NON_BREAKING, "NON-BREAKING CHANGES"),
    )
    if not report.findings:
        return ["No differences found."]
    for change_class, heading in sections:
        group = [f for f in report.findings if f.change_class is change_class]
        if not group:
            continue
        out.append(f"{heading} ({len(group)})")
        for finding in group:
            line = f"  {finding.rule_id} {finding.slug}: {sanitize(finding.message)}"
            out.append(_paint(line, _COLORS[finding.severity], color) if change_class is ChangeClass.BREAKING else line)
            where = _where(finding)
            if where != "-":
                out.append(f"      at {where}")
            if verbose and finding.evidence:
                out.append(f"      evidence: {_evidence(finding)}")
        out.append("")
    return out


def _summary(report: Report) -> str:
    sev = report.count_by_severity()
    parts = ", ".join(f"{name} {count}" for name, count in sev.items() if count)
    total = len(report.findings)
    detail = f" ({parts})" if parts else ""
    executed = len(report.rules_executed)
    skipped = len(report.rules_skipped)
    unit = "operations compared" if report.mode == "compare" else "checks"
    summary = (
        f"Summary: {total} finding(s){detail}; {report.checks_performed} {unit}; "
        f"{executed} rules run, {skipped} skipped."
    )
    if report.filtered_below_min_severity:
        summary += f" {report.filtered_below_min_severity} below min-severity hidden."
    return summary


def _gate_line(report: Report, fail_on: Severity | None, color: bool) -> str:
    if fail_on is None:
        return "Gate: not enforced (fail-on = none)."
    violations = report.violations(fail_on)
    if violations:
        return _paint(
            f"Gate: FAILED - {len(violations)} finding(s) at or above {fail_on.name} "
            f"(fail-on = {fail_on.name.lower()}).",
            "1;31",
            color,
        )
    return _paint(f"Gate: passed (fail-on = {fail_on.name.lower()}).", "32", color)
