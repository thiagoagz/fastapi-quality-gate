"""Report renderers: terminal text, JSON and SARIF."""

from __future__ import annotations

from pathlib import Path

from fastapi_quality_gate.errors import InputError
from fastapi_quality_gate.models import Report, Severity
from fastapi_quality_gate.reports.json_report import render_json, report_to_dict, schema_text
from fastapi_quality_gate.reports.sarif import render_sarif, report_to_sarif
from fastapi_quality_gate.reports.text import render_text

FORMATS = ("text", "json", "sarif")


def render(
    report: Report,
    fmt: str,
    *,
    fail_on: Severity | None,
    color: bool = False,
    verbose: bool = False,
    base_dir: Path | None = None,
) -> str:
    """Render ``report`` in ``fmt`` (``text``, ``json`` or ``sarif``)."""
    if fmt == "text":
        return render_text(report, fail_on=fail_on, color=color, verbose=verbose)
    if fmt == "json":
        return render_json(report, fail_on=fail_on)
    if fmt == "sarif":
        return render_sarif(report, base_dir=base_dir)
    raise InputError(f"unknown report format {fmt!r}; use one of: {', '.join(FORMATS)}")


__all__ = [
    "FORMATS",
    "render",
    "render_json",
    "render_sarif",
    "render_text",
    "report_to_dict",
    "report_to_sarif",
    "schema_text",
]
