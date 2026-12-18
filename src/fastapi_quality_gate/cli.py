"""Command line interface (``fqg``).

Exit codes (stable, documented in docs/cli.md):

* ``0``: analysis finished and no finding reaches the ``fail-on`` threshold.
* ``1``: at least one finding reaches the threshold.
* ``2``: execution, configuration or input error (including bad command line).
"""

from __future__ import annotations

import argparse
import json
import os
import sys
import traceback
from collections.abc import Sequence
from pathlib import Path

from fastapi_quality_gate._version import __version__
from fastapi_quality_gate.config import Config, load_config, resolve_rule_name
from fastapi_quality_gate.engine import QualityGate, severity_threshold
from fastapi_quality_gate.errors import ConfigError, FQGError, InputError
from fastapi_quality_gate.models import Category, Report, RuleMeta, Severity
from fastapi_quality_gate.reports import FORMATS, render, schema_text
from fastapi_quality_gate.rules import all_metas

EXIT_OK, EXIT_VIOLATIONS, EXIT_ERROR = 0, 1, 2
_SEVERITIES = [s.name.lower() for s in Severity]


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="fqg",
        description="FastAPI Quality Gate: analyse OpenAPI contracts and FastAPI applications.",
        epilog="Exit codes: 0 = passed, 1 = findings at or above --fail-on, 2 = error.",
    )
    parser.add_argument("--version", action="version", version=f"fqg {__version__}")
    sub = parser.add_subparsers(dest="command", required=True, metavar="COMMAND")

    def common(p: argparse.ArgumentParser) -> None:
        p.add_argument(
            "--config",
            metavar="FILE",
            help="TOML file (pyproject.toml uses [tool.fqg]). Default: nearest pyproject.toml with [tool.fqg].",
        )
        p.add_argument("--no-config", action="store_true", help="Ignore configuration files; use defaults.")
        p.add_argument("--format", choices=FORMATS, default="text", help="Report format (default: text).")
        p.add_argument("-o", "--output", metavar="FILE", help="Write the report to FILE instead of stdout.")
        p.add_argument(
            "--fail-on", metavar="LEVEL", help=f"Lowest severity that fails the run: {', '.join(_SEVERITIES)} or none."
        )
        p.add_argument(
            "--min-severity", metavar="LEVEL", choices=_SEVERITIES, help="Hide findings below this severity."
        )
        p.add_argument("--select", metavar="RULES", help="Comma-separated rule ids/slugs; run ONLY these.")
        p.add_argument("--ignore", metavar="RULES", help="Comma-separated rule ids/slugs to disable.")
        p.add_argument(
            "--color", choices=("auto", "always", "never"), default="auto", help="Colour text output (default: auto)."
        )
        p.add_argument("-v", "--verbose", action="store_true", help="Include evidence and explanations in text output.")
        p.add_argument("-q", "--quiet", action="store_true", help="Suppress informational messages on stderr.")
        p.add_argument("--debug", action="store_true", help="Show tracebacks for internal errors.")

    check = sub.add_parser(
        "check",
        help="Analyse an OpenAPI document or a FastAPI application.",
        description="Analyse an OpenAPI document or a FastAPI application.",
    )
    source = check.add_mutually_exclusive_group(required=True)
    source.add_argument(
        "--openapi", metavar="FILE", help="OpenAPI 3.0/3.1 document (JSON or YAML). Never imports code."
    )
    source.add_argument(
        "--app",
        metavar="MODULE:ATTR",
        help="FastAPI app as 'package.module:app'. WARNING: importing runs that module's top-level code.",
    )
    check.add_argument(
        "--app-dir",
        metavar="DIR",
        help="Directory added to sys.path when importing --app (default: current directory).",
    )
    check.add_argument(
        "--factory", action="store_true", help="Treat --app as a zero-argument factory returning the application."
    )
    common(check)

    compare = sub.add_parser(
        "compare",
        help="Compare two OpenAPI documents and classify the changes.",
        description="Compare two OpenAPI documents and classify the changes.",
    )
    compare.add_argument("--base", required=True, metavar="FILE", help="The previous (released) contract.")
    compare.add_argument("--target", required=True, metavar="FILE", help="The new contract.")
    common(compare)

    rules = sub.add_parser("rules", help="List all rules and contract-change types.")
    rules.add_argument("--format", choices=("text", "json"), default="text")
    rules.add_argument("--category", choices=[c.value for c in Category])

    explain = sub.add_parser("explain", help="Show the documentation of one rule.")
    explain.add_argument("rule", help="Rule id (FQG101) or slug (duplicate-operation-id).")

    sub.add_parser("schema", help="Print the JSON Schema of the JSON report.")
    return parser


def _split(value: str | None, metas: dict[str, RuleMeta]) -> list[RuleMeta]:
    if not value:
        return []
    return [resolve_rule_name(item.strip(), metas) for item in value.split(",") if item.strip()]


def _build_config(args: argparse.Namespace, metas: dict[str, RuleMeta]) -> tuple[Config, Severity | None]:
    config = Config() if args.no_config else load_config(args.config, metas)
    enable: dict[str, bool] = {}
    selected = _split(args.select, metas)
    if selected:
        enable = dict.fromkeys(metas, False)
        enable.update({m.slug: True for m in selected})
    for meta in _split(args.ignore, metas):
        enable[meta.slug] = False
    min_severity = Severity.parse(args.min_severity) if args.min_severity else None
    config = config.with_overrides(min_severity=min_severity, enable=enable or None)
    if args.fail_on is not None:
        config = config.with_overrides(fail_on=severity_threshold(args.fail_on))
    return config, config.fail_on


def _want_color(args: argparse.Namespace) -> bool:
    if args.format != "text" or args.output:
        return False
    if args.color == "always":
        return True
    if args.color == "never" or os.environ.get("NO_COLOR"):
        return False
    return sys.stdout.isatty()


def _emit(args: argparse.Namespace, report: Report, fail_on: Severity | None, inputs: Sequence[str]) -> None:
    text = render(
        report, args.format, fail_on=fail_on, color=_want_color(args), verbose=args.verbose, base_dir=Path.cwd()
    )
    if args.output:
        target = Path(args.output)
        if target.is_dir():
            raise InputError(f"{target}: is a directory")
        resolved = target.resolve()
        for source in inputs:
            if source and Path(source).resolve() == resolved:
                raise InputError(f"refusing to overwrite the analysed input {source!r} with the report")
        try:
            target.write_text(text, encoding="utf-8", newline="\n")
        except OSError as exc:
            raise InputError(f"{target}: cannot write report: {exc.strerror or exc}") from exc
        if not args.quiet:
            print(f"fqg: wrote {args.format} report to {target}", file=sys.stderr)
    else:
        sys.stdout.write(text)
        sys.stdout.flush()


def _cmd_check(args: argparse.Namespace) -> int:
    metas = all_metas()
    config, fail_on = _build_config(args, metas)
    gate = QualityGate(config)
    if args.openapi:
        report = gate.analyze_openapi(args.openapi)
        inputs = [args.openapi]
    else:
        from fastapi_quality_gate.integrations.fastapi import load_app

        if not args.quiet:
            print(
                f"fqg: importing {args.app!r} executes that module's top-level code. "
                "Use --openapi with an exported document to avoid importing.",
                file=sys.stderr,
            )
        app = load_app(args.app, app_dir=args.app_dir, factory=args.factory)
        report = gate.analyze_app(app, name=args.app)
        inputs = []
    _emit(args, report, fail_on, inputs)
    return EXIT_VIOLATIONS if report.violations(fail_on) else EXIT_OK


def _cmd_compare(args: argparse.Namespace) -> int:
    metas = all_metas()
    config, fail_on = _build_config(args, metas)
    report = QualityGate(config).compare(args.base, args.target)
    _emit(args, report, fail_on, [args.base, args.target])
    return EXIT_VIOLATIONS if report.violations(fail_on) else EXIT_OK


def _cmd_rules(args: argparse.Namespace) -> int:
    metas = [m for m in all_metas().values() if not args.category or m.category.value == args.category]
    metas.sort(key=lambda m: m.id)
    if args.format == "json":
        payload = [
            {
                "id": m.id,
                "slug": m.slug,
                "name": m.name,
                "category": m.category.value,
                "default_severity": m.default_severity.name,
                "kind": m.default_kind.value,
                "default_enabled": m.default_enabled,
                "requires_app": m.requires_app,
                "change_class": m.change_class.value if m.change_class else None,
            }
            for m in metas
        ]
        print(json.dumps(payload, indent=2))
        return EXIT_OK
    width = max(len(m.slug) for m in metas)
    for m in metas:
        flags = ("" if m.default_enabled else " [off by default]") + (" [needs --app]" if m.requires_app else "")
        print(f"{m.id}  {m.slug:<{width}}  {m.default_severity.name:<8} {m.category.value:<9} {m.name}{flags}")
    return EXIT_OK


def _cmd_explain(args: argparse.Namespace) -> int:
    meta = resolve_rule_name(args.rule, all_metas())
    print(f"{meta.id}  {meta.slug}  ({meta.name})")
    print(
        f"Category: {meta.category.value}   Default severity: {meta.default_severity.name}   "
        f"Kind: {meta.default_kind.value}"
    )
    enabled, needs_app = ("yes" if meta.default_enabled else "no"), ("yes" if meta.requires_app else "no")
    print(f"Enabled by default: {enabled}   Needs --app: {needs_app}")
    if meta.change_class:
        print(f"Compatibility class: {meta.change_class.value}")
    print(f"\n{meta.description}\n\nWhy it matters:\n  {meta.explanation}\n\nHow to fix:\n  {meta.suggestion}")
    if meta.options:
        print("\nOptions ([tool.fqg.rules." + meta.slug + "]):")
        for name, spec in meta.options.items():
            print(f"  {name} ({spec.type}, default {spec.default!r}): {spec.description}")
    return EXIT_OK


def main(argv: Sequence[str] | None = None) -> int:
    """Entry point; returns the process exit code."""
    for stream in (sys.stdout, sys.stderr):
        reconfigure = getattr(stream, "reconfigure", None)
        if reconfigure is not None:
            reconfigure(errors="replace")
    parser = _build_parser()
    args = parser.parse_args(argv)
    handlers = {
        "check": _cmd_check,
        "compare": _cmd_compare,
        "rules": _cmd_rules,
        "explain": _cmd_explain,
    }
    try:
        if args.command == "schema":
            sys.stdout.write(schema_text())
            return EXIT_OK
        return handlers[args.command](args)
    except FQGError as exc:
        print(f"fqg: error: {exc}", file=sys.stderr)
        return EXIT_ERROR
    except KeyboardInterrupt:
        print("fqg: interrupted", file=sys.stderr)
        return EXIT_ERROR
    except Exception as exc:
        if getattr(args, "debug", False):
            traceback.print_exc()
        print(
            f"fqg: internal error: {type(exc).__name__}: {exc}. Re-run with --debug and please report it.",
            file=sys.stderr,
        )
        return EXIT_ERROR


if __name__ == "__main__":  # pragma: no cover
    sys.exit(main())


__all__ = ["ConfigError", "main"]
