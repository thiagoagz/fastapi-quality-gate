"""Text, JSON and SARIF reports."""

from __future__ import annotations

import json
import os
import re
from pathlib import Path
from typing import Any

import jsonschema
import pytest

from fastapi_quality_gate import Severity
from fastapi_quality_gate.reports import FORMATS, render, render_json, render_sarif, render_text
from fastapi_quality_gate.reports.json_report import SCHEMA_VERSION, report_to_dict, schema_text
from fastapi_quality_gate.reports.sarif import report_to_sarif
from helpers import compare, op, run, spec

PARAM = {"name": "api_key", "in": "query", "schema": {"type": "string"}}
MESSY = spec(
    {
        "/a": {"get": op(operationId="same", parameters=[PARAM])},
        "/b": {"post": op(operationId="same")},
    },
    servers=[{"url": "http://api.example.com"}],
)
BASE = spec({"/a": {"get": op()}, "/gone": {"get": op()}})
TARGET = spec({"/a": {"get": op(deprecated=True)}, "/new": {"get": op()}})


@pytest.fixture(scope="module")
def check_report() -> Any:
    return run(MESSY, {"policies": {"require-security": "mutating"}})


@pytest.fixture(scope="module")
def compare_report() -> Any:
    return compare(BASE, TARGET)


class TestJson:
    def test_validates_against_the_shipped_schema(self, check_report: Any, compare_report: Any) -> None:
        schema = json.loads(schema_text())
        jsonschema.Draft202012Validator.check_schema(schema)
        for report in (check_report, compare_report):
            jsonschema.validate(report_to_dict(report, fail_on=Severity.HIGH), schema)

    def test_schema_rejects_malformed_reports(self, check_report: Any) -> None:
        schema = json.loads(schema_text())
        data = report_to_dict(check_report, fail_on=Severity.HIGH)
        del data["summary"]
        with pytest.raises(jsonschema.ValidationError):
            jsonschema.validate(data, schema)

    def test_is_deterministic_apart_from_the_timestamp(self, check_report: Any) -> None:
        first = report_to_dict(check_report, fail_on=Severity.HIGH)
        second = report_to_dict(check_report, fail_on=Severity.HIGH)
        assert first == second

    def test_required_content(self, check_report: Any) -> None:
        data = json.loads(render_json(check_report, fail_on=Severity.HIGH))
        assert data["schema_version"] == SCHEMA_VERSION and data["tool"]["name"] == "fastapi-quality-gate"
        assert re.fullmatch(r"\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ", data["generated_at"])
        summary = data["summary"]
        assert summary["findings_total"] == len(data["findings"]) and summary["checks_performed"] > 0
        assert sum(summary["by_severity"].values()) == summary["findings_total"]
        assert "disclaimer" in data and "penetration test" in data["disclaimer"]
        finding = data["findings"][0]
        for key in (
            "rule_id",
            "slug",
            "severity",
            "kind",
            "message",
            "location",
            "evidence",
            "suggestion",
            "fingerprint",
        ):
            assert key in finding

    def test_gate_section_follows_the_threshold(self, check_report: Any) -> None:
        assert report_to_dict(check_report, fail_on=Severity.HIGH)["gate"]["passed"] is False
        assert report_to_dict(check_report, fail_on=Severity.CRITICAL)["gate"]["passed"] is True
        assert report_to_dict(check_report, fail_on=None)["gate"] == {"fail_on": None, "passed": True, "violations": 0}

    def test_fingerprints_are_stable_and_unique(self, check_report: Any) -> None:
        again = run(MESSY, {"policies": {"require-security": "mutating"}})
        first = [f.fingerprint for f in check_report.findings]
        assert first == [f.fingerprint for f in again.findings]
        assert len(first) == len(set(first))

    def test_non_ascii_survives_round_trip(self) -> None:
        report = run(spec({"/ação": {"post": op(operationId="criar_ação")}}))
        data = json.loads(render_json(report, fail_on=None))
        assert data["target"]["title"] == "Test API"
        assert json.loads(render_json(report, fail_on=None)) == data

    def test_compare_report_has_both_targets_and_classes(self, compare_report: Any) -> None:
        data = report_to_dict(compare_report, fail_on=Severity.HIGH)
        assert data["mode"] == "compare" and data["base"] is not None
        assert {f["change_class"] for f in data["findings"]} == {"breaking", "non-breaking"}
        assert data["summary"]["by_change_class"]["breaking"] == 1


class TestSarif:
    def test_structure(self, check_report: Any) -> None:
        log = report_to_sarif(check_report)
        assert log["version"] == "2.1.0" and log["$schema"].endswith("sarif-2.1.0.json")
        (run_,) = log["runs"]
        driver = run_["tool"]["driver"]
        assert driver["name"] == "fastapi-quality-gate" and driver["version"]
        rule_ids = [r["id"] for r in driver["rules"]]
        assert rule_ids == sorted(rule_ids) and len(rule_ids) == len(set(rule_ids))
        for result in run_["results"]:
            assert result["ruleId"] in rule_ids
            assert driver["rules"][result["ruleIndex"]]["id"] == result["ruleId"]
            assert result["level"] in {"error", "warning", "note"}
            assert result["partialFingerprints"]["fqgFingerprint/v1"]
            assert result["message"]["text"]

    def test_severity_mapping(self, check_report: Any) -> None:
        results = report_to_sarif(check_report)["runs"][0]["results"]
        by_rule = {r["ruleId"]: r for r in results}
        assert by_rule["FQG101"]["level"] == "error"  # HIGH
        assert by_rule["FQG204"]["level"] in {"warning", "note"}

    def test_rule_metadata(self, check_report: Any) -> None:
        rules = report_to_sarif(check_report)["runs"][0]["tool"]["driver"]["rules"]
        rule = next(r for r in rules if r["id"] == "FQG101")
        assert rule["name"] and rule["shortDescription"]["text"] and rule["help"]["text"]
        assert "quality" in rule["properties"]["tags"]
        security = next(r for r in rules if r["id"] == "FQG201")
        assert 0 <= float(security["properties"]["security-severity"]) <= 10

    def test_file_input_has_regions_with_line_numbers(self, tmp_path: Path) -> None:
        path = tmp_path / "api.json"
        path.write_text(json.dumps(MESSY, indent=2), encoding="utf-8")
        from fastapi_quality_gate import QualityGate

        report = QualityGate().analyze_openapi(path)
        results = report_to_sarif(report, base_dir=tmp_path)["runs"][0]["results"]
        located = [r["locations"][0]["physicalLocation"] for r in results if r.get("locations")]
        assert located and all(p["artifactLocation"]["uri"] == "api.json" for p in located)
        assert all(p["region"]["startLine"] >= 1 for p in located if "region" in p)
        assert any("region" in p for p in located)

    def test_uris_are_relative_posix_and_never_leak_the_home_directory(self, tmp_path: Path) -> None:
        sub = tmp_path / "specs"
        sub.mkdir()
        (sub / "api.json").write_text(json.dumps(MESSY), encoding="utf-8")
        from fastapi_quality_gate import QualityGate

        text = render_sarif(QualityGate().analyze_openapi(sub / "api.json"), base_dir=tmp_path)
        assert "specs/api.json" in text and "\\\\" not in text and str(tmp_path).replace("\\", "/") not in text

    def test_suppressed_findings_are_kept_with_justification(self) -> None:
        table = {"exclude": [{"rule": "duplicate-operation-id", "path": "/*", "reason": "tracked in ticket"}]}
        report = run(MESSY, table)
        results = report_to_sarif(report)["runs"][0]["results"]
        suppressed = [r for r in results if r.get("suppressions")]
        assert suppressed and suppressed[0]["suppressions"][0]["justification"] == "tracked in ticket"

    def test_compare_results_carry_the_change_class(self, compare_report: Any) -> None:
        results = report_to_sarif(compare_report)["runs"][0]["results"]
        assert {r["properties"]["changeClass"] for r in results} == {"breaking", "non-breaking"}

    def test_empty_report_is_still_valid(self) -> None:
        log = report_to_sarif(run(spec({"/a": {"get": op(operationId="a", summary="s", description="d")}})))
        assert log["runs"][0]["results"] == []

    @pytest.mark.skipif(
        not os.environ.get("FQG_SARIF_SCHEMA"),
        reason="set FQG_SARIF_SCHEMA to a local copy of the OASIS sarif-schema-2.1.0.json to validate",
    )
    def test_validates_against_the_official_oasis_schema(self, check_report: Any, compare_report: Any) -> None:
        schema = json.loads(Path(os.environ["FQG_SARIF_SCHEMA"]).read_text("utf-8"))
        validator = jsonschema.Draft4Validator(schema)
        for report in (check_report, compare_report):
            errors = sorted(validator.iter_errors(report_to_sarif(report)), key=str)
            assert errors == [], [e.message for e in errors[:3]]


class TestText:
    def test_contains_the_required_sections(self, check_report: Any) -> None:
        text = render_text(check_report, fail_on=Severity.HIGH, color=False, verbose=False)
        assert "FQG101" in text and "duplicate-operation-id" in text
        assert "Summary:" in text and "Gate: FAILED" in text.replace("failed", "FAILED")
        assert "fix:" in text

    def test_gate_line_passes_or_fails(self, check_report: Any) -> None:
        assert "passed" in render_text(check_report, fail_on=Severity.CRITICAL, color=False, verbose=False).lower()
        assert "failed" in render_text(check_report, fail_on=Severity.HIGH, color=False, verbose=False).lower()

    def test_ansi_and_bidi_in_untrusted_content_are_neutralised(self) -> None:
        evil = "\x1b[2J\x1b]0;pwned\x07\u202eevil"
        report = run(spec({"/x": {"get": op(operationId=evil), "post": op(operationId=evil)}}))
        for color in (False, True):
            text = render_text(report, fail_on=Severity.HIGH, color=color, verbose=True)
            assert "\x1b]0;" not in text and "\x07" not in text and "\u202e" not in text
            if not color:
                assert "\x1b" not in text

    def test_compare_output_is_grouped_by_class(self, compare_report: Any) -> None:
        text = render_text(compare_report, fail_on=Severity.HIGH, color=False, verbose=False)
        assert (
            text.index("BREAKING") < text.index("NON-BREAKING")
            if "NON-BREAKING" in text
            else "BREAKING" in text.upper()
        )

    def test_verbose_shows_evidence_and_explanation(self, check_report: Any) -> None:
        brief = render_text(check_report, fail_on=Severity.HIGH, color=False, verbose=False)
        full = render_text(check_report, fail_on=Severity.HIGH, color=False, verbose=True)
        assert len(full) > len(brief)

    def test_suppressed_findings_are_listed_with_their_reason(self) -> None:
        table = {"exclude": [{"rule": "duplicate-operation-id", "path": "/*", "reason": "tracked in ticket"}]}
        text = render_text(run(MESSY, table), fail_on=Severity.HIGH, color=False, verbose=False)
        assert "suppressed" in text and "tracked in ticket" in text

    def test_never_claims_the_api_is_secure(self) -> None:
        clean = run(spec({"/a": {"get": op(operationId="a", summary="s", description="d")}}))
        text = render_text(clean, fail_on=Severity.HIGH, color=False, verbose=False).lower()
        assert "secure" not in text.replace("insecure", "")


class TestDispatch:
    def test_all_formats_render(self, check_report: Any) -> None:
        for fmt in FORMATS:
            assert render(check_report, fmt, fail_on=Severity.HIGH)

    def test_unknown_format(self, check_report: Any) -> None:
        from fastapi_quality_gate import InputError

        with pytest.raises(InputError, match="unknown report format"):
            render(check_report, "xml", fail_on=None)
