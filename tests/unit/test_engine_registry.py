"""The engine, the rule registry and custom rules."""

from __future__ import annotations

import json
from collections.abc import Iterable
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import pytest

from fastapi_quality_gate import (
    Category,
    ConfigError,
    Finding,
    FindingKind,
    InputError,
    QualityGate,
    Rule,
    RuleExecutionError,
    Severity,
    parse_config,
)
from fastapi_quality_gate.context import AnalysisContext
from fastapi_quality_gate.contract.catalog import CHANGE_TYPES
from fastapi_quality_gate.models import RuleMeta, Scope
from fastapi_quality_gate.rules import BUILTIN_RULE_CLASSES, all_metas, builtin_rules
from helpers import op, run, spec


def make_meta(**overrides: Any) -> RuleMeta:
    base: dict[str, Any] = {
        "id": "ACME001",
        "slug": "no-tags",
        "name": "Operations must have tags",
        "description": "Every operation needs at least one tag.",
        "category": Category.QUALITY,
        "default_severity": Severity.LOW,
        "default_kind": FindingKind.POLICY_VIOLATION,
        "explanation": "Tags drive the generated documentation navigation.",
        "suggestion": "Add a tag.",
        "scope": Scope.OPERATION,
    }
    base.update(overrides)
    return RuleMeta(**base)


class NoTags(Rule):
    meta = make_meta()

    def check(self, ctx: AnalysisContext) -> Iterable[Finding]:
        for operation in ctx.document.operations:
            if not operation.node.get("tags"):
                yield ctx.finding(self.meta, f"{operation.label} has no tags.", location=ctx.location(operation))


class TestRegistry:
    def test_ids_and_slugs_are_unique_across_rules_and_change_types(self) -> None:
        metas = all_metas()
        assert len({m.id for m in metas.values()}) == len(metas)
        assert len(metas) == len(BUILTIN_RULE_CLASSES) + len(CHANGE_TYPES)

    def test_every_rule_is_fully_documented(self) -> None:
        for meta in all_metas().values():
            assert meta.name and meta.description and meta.explanation and meta.suggestion, meta.id
            assert meta.explanation.rstrip().endswith((".", ")")), f"{meta.id}: explanation should be a sentence"

    def test_ids_follow_the_numbering_scheme(self) -> None:
        bands = {Category.SECURITY: "FQG2", Category.CONTRACT: "FQG3", Category.STRUCTURE: "FQG0"}
        for meta in all_metas().values():
            if meta.category in bands:
                assert meta.id.startswith(bands[meta.category]), meta.id

    def test_critical_is_never_a_default_severity(self) -> None:
        """CRITICAL is reserved for configuration overrides: static evidence alone rarely justifies it."""
        assert all(m.default_severity is not Severity.CRITICAL for m in all_metas().values())

    def test_security_rules_never_claim_certainty_they_cannot_have(self) -> None:
        for meta in all_metas().values():
            if meta.category is Category.SECURITY:
                assert meta.default_kind is not FindingKind.DEFECT or meta.id in {"FQG201", "FQG208"}, meta.id

    def test_option_defaults_are_valid_for_their_declared_type(self) -> None:
        for meta in all_metas().values():
            for name, option in meta.options.items():
                assert option.type in {"bool", "int", "str", "list[str]", "float"}, (meta.id, name)
        parse_config({}, all_metas())

    def test_builtin_rules_instantiate_without_arguments(self) -> None:
        assert len(builtin_rules()) == len(BUILTIN_RULE_CLASSES)

    def test_rules_are_documented_in_docs(self) -> None:
        doc = Path(__file__).resolve().parents[2] / "docs" / "rules.md"
        if not doc.exists():
            pytest.skip("docs/rules.md not generated yet")
        text = doc.read_text("utf-8")
        for meta in all_metas().values():
            assert meta.id in text and meta.slug in text, meta.id


class TestCustomRules:
    def test_registered_explicitly_and_runs(self) -> None:
        gate = QualityGate(extra_rules=[NoTags()])
        report = gate.analyze_openapi(spec({"/a": {"get": op()}, "/b": {"get": op(tags=["x"])}}))
        (finding,) = [f for f in report.findings if f.rule_id == "ACME001"]
        assert finding.location.path == "/a" and finding.severity is Severity.LOW
        assert finding.kind is FindingKind.POLICY_VIOLATION

    def test_custom_rules_are_configurable_like_builtins(self) -> None:
        gate_metas = all_metas([NoTags()])
        config = parse_config({"rules": {"no-tags": {"severity": "high"}}}, gate_metas)
        report = QualityGate(config, extra_rules=[NoTags()]).analyze_openapi(spec({"/a": {"get": op()}}))
        assert [f.severity for f in report.findings if f.rule_id == "ACME001"] == [Severity.HIGH]
        off = parse_config({"rules": {"no-tags": False}}, gate_metas)
        report = QualityGate(off, extra_rules=[NoTags()]).analyze_openapi(spec({"/a": {"get": op()}}))
        assert not [f for f in report.findings if f.rule_id == "ACME001"]
        assert "no-tags" in {s.slug for s in report.rules_skipped}

    def test_unknown_custom_rule_names_are_rejected_without_registration(self) -> None:
        with pytest.raises(ConfigError):
            parse_config({"rules": {"no-tags": {"severity": "high"}}}, all_metas())

    def test_cannot_reuse_a_builtin_id_or_slug(self) -> None:
        class Clash(NoTags):
            meta = make_meta(id="FQG101")

        class SlugClash(NoTags):
            meta = make_meta(slug="duplicate-operation-id")

        for rule in (Clash(), SlugClash()):
            with pytest.raises(ConfigError):
                all_metas([rule])

    @pytest.mark.parametrize("bad_id", ["", "fqg999", "X", "A-B-C", "ACME_001", "FQG999"])
    def test_invalid_custom_ids(self, bad_id: str) -> None:
        class Bad(NoTags):
            meta = make_meta(id=bad_id)

        with pytest.raises(ConfigError):
            all_metas([Bad()])

    @pytest.mark.parametrize("bad_slug", ["", "No-Tags", "no_tags", "-x", "x-", "x--y"])
    def test_invalid_slugs(self, bad_slug: str) -> None:
        class Bad(NoTags):
            meta = make_meta(slug=bad_slug)

        with pytest.raises(ConfigError):
            all_metas([Bad()])

    def test_a_crashing_rule_is_reported_with_its_id_not_swallowed(self) -> None:
        class Boom(NoTags):
            meta = make_meta(id="ACME002", slug="boom")

            def check(self, ctx: AnalysisContext) -> Iterable[Finding]:
                raise RuntimeError("bug in custom rule")
                yield  # pragma: no cover

        with pytest.raises(RuleExecutionError) as info:
            QualityGate(extra_rules=[Boom()]).analyze_openapi(spec())
        assert "ACME002" in str(info.value) and "bug in custom rule" in str(info.value)

    def test_nothing_is_loaded_from_entry_points_or_the_environment(self) -> None:
        """Only rules passed to ``extra_rules`` run; there is no discovery mechanism."""
        import importlib.metadata as md

        groups = {ep.group for dist in md.distributions() for ep in dist.entry_points}  # same on 3.11 - 3.14
        assert not any(group.startswith("fastapi_quality_gate") for group in groups)
        assert len(QualityGate()._rules) == len(BUILTIN_RULE_CLASSES)


class TestEngineApi:
    def test_analyze_text_json_and_yaml(self) -> None:
        gate = QualityGate()
        document = spec({"/a": {"get": op(operationId="same")}, "/b": {"get": op(operationId="same")}})
        as_json = gate.analyze_openapi_text(json.dumps(document), "json", name="inline.json")
        import yaml

        as_yaml = gate.analyze_openapi_text(yaml.safe_dump(document), "yaml", name="inline.yaml")
        assert [f.slug for f in as_json.findings] == [f.slug for f in as_yaml.findings]
        assert "duplicate-operation-id" in {f.slug for f in as_json.findings}

    def test_analyze_text_validates_format_and_size(self) -> None:
        gate = QualityGate(parse_config({"max-input-bytes": 100}, all_metas()))
        with pytest.raises(InputError, match="fmt"):
            gate.analyze_openapi_text("{}", "xml")
        with pytest.raises(InputError, match="exceeds"):
            gate.analyze_openapi_text(" " * 200 + "{}", "json")
        with pytest.raises(InputError, match="object"):
            QualityGate().analyze_openapi_text("[1]", "json")

    def test_clock_is_injectable_so_reports_are_reproducible(self) -> None:
        fixed = datetime(2030, 1, 2, 3, 4, 5, tzinfo=UTC)
        report = QualityGate(clock=lambda: fixed).analyze_openapi(spec())
        assert report.generated_at == fixed

    def test_path_like_objects_are_accepted(self, tmp_path: Path) -> None:
        path = tmp_path / "api.json"
        path.write_text(json.dumps(spec({"/a": {"get": op()}})), encoding="utf-8")
        assert QualityGate().analyze_openapi(path).target.file == str(path)
        assert QualityGate().analyze_openapi(str(path)).target.file == str(path)

    def test_the_analysed_mapping_is_never_mutated(self) -> None:
        import copy

        document = spec({"/a": {"get": op(operationId="x")}, "/b": {"get": op(operationId="x")}})
        before = copy.deepcopy(document)
        run(document)
        QualityGate().compare(document, spec({}))
        assert document == before

    def test_disabled_and_skipped_rules_are_accounted_for(self) -> None:
        report = run(spec(), {"rules": {"missing-description": False}})
        reasons = {s.slug: s.reason for s in report.rules_skipped}
        assert reasons["missing-description"] == "disabled"
        assert "FastAPI" in reasons["debug-enabled"]

    def test_unsupported_versions_only_run_structural_rules(self) -> None:
        report = run({"openapi": "4.0.0", "paths": {"/a": {"get": op()}}})
        assert {m.category for m in report.rules_executed} == {Category.STRUCTURE}
        assert "unsupported-openapi-version" in {m.slug for m in report.rules_executed}

    def test_min_severity_filters_and_counts_what_it_hid(self) -> None:
        document = spec({"/a": {"get": op()}})
        everything = run(document)
        filtered = run(document, {"min-severity": "high"})
        assert filtered.filtered_below_min_severity == len(everything.findings) - len(filtered.findings) > 0

    def test_results_are_ordered_by_severity_then_rule(self) -> None:
        report = run(
            spec({"/a": {"get": op(operationId="x")}, "/b": {"post": op(operationId="x")}}),
            {"policies": {"require-security": "all"}},
        )
        severities = [f.severity for f in report.findings]
        assert severities == sorted(severities, reverse=True)

    def test_exit_code_helpers(self) -> None:
        report = run(spec({"/a": {"get": op(operationId="x")}, "/b": {"get": op(operationId="x")}}))
        assert report.exit_code(Severity.HIGH) == 1
        assert report.exit_code(None) == 0
        assert report.exit_code(Severity.CRITICAL) == 0
        assert report.max_severity() is Severity.HIGH
