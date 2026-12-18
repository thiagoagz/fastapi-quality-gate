"""Command-line interface: exit codes, formats, overrides and safety."""

from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path
from typing import Any

import pytest
import yaml

from fastapi_quality_gate import __version__
from fastapi_quality_gate.cli import main
from helpers import op, spec

APPS = Path(__file__).resolve().parents[1] / "fixtures" / "apps"

CLEAN = spec({"/items": {"get": op(operationId="list_items", summary="List", description="List items.")}})
DUPLICATE_IDS = spec(
    {"/a": {"get": op(operationId="same")}, "/b": {"get": op(operationId="same")}},
)


def write(path: Path, document: Any) -> str:
    path.write_text(json.dumps(document), encoding="utf-8")
    return str(path)


@pytest.fixture
def project(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    """An empty working directory, so no stray pyproject.toml is discovered."""
    monkeypatch.chdir(tmp_path)
    return tmp_path


def fqg(*argv: str) -> int:
    return main(list(argv))


class TestExitCodes:
    def test_clean_document_exits_zero(self, project: Path, capsys: pytest.CaptureFixture[str]) -> None:
        assert fqg("check", "--openapi", write(project / "o.json", CLEAN), "--no-config") == 0
        out = capsys.readouterr().out
        assert "0 finding(s)" in out and "Gate: passed" in out

    def test_violations_exit_one(self, project: Path) -> None:
        assert fqg("check", "--openapi", write(project / "o.json", DUPLICATE_IDS), "--no-config") == 1

    def test_missing_file_exits_two(self, project: Path, capsys: pytest.CaptureFixture[str]) -> None:
        assert fqg("check", "--openapi", "nope.json", "--no-config") == 2
        assert "fqg: error" in capsys.readouterr().err

    def test_malformed_json_exits_two(self, project: Path) -> None:
        (project / "bad.json").write_text("{not json", encoding="utf-8")
        assert fqg("check", "--openapi", "bad.json", "--no-config") == 2

    def test_unsupported_version_is_reported_not_crashed(
        self, project: Path, capsys: pytest.CaptureFixture[str]
    ) -> None:
        code = fqg("check", "--openapi", write(project / "o.json", {"swagger": "2.0", "paths": {}}), "--no-config")
        assert code in {1, 2}
        assert "traceback" not in capsys.readouterr().err.lower()

    def test_unknown_rule_in_select_exits_two(self, project: Path, capsys: pytest.CaptureFixture[str]) -> None:
        assert fqg("check", "--openapi", write(project / "o.json", CLEAN), "--no-config", "--select", "nope") == 2
        assert "nope" in capsys.readouterr().err

    def test_usage_error_exits_two_via_argparse(self) -> None:
        with pytest.raises(SystemExit) as info:
            fqg("check")
        assert info.value.code == 2

    def test_internal_errors_exit_two_not_one(
        self, project: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
    ) -> None:
        def boom(*_: Any, **__: Any) -> None:
            raise RuntimeError("kaboom")

        monkeypatch.setattr("fastapi_quality_gate.cli.QualityGate.analyze_openapi", boom)
        assert fqg("check", "--openapi", write(project / "o.json", CLEAN), "--no-config") == 2
        assert "internal error" in capsys.readouterr().err

    def test_debug_prints_traceback(
        self, project: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
    ) -> None:
        def boom(*_: Any, **__: Any) -> None:
            raise RuntimeError("kaboom")

        monkeypatch.setattr("fastapi_quality_gate.cli.QualityGate.analyze_openapi", boom)
        fqg("check", "--openapi", write(project / "o.json", CLEAN), "--no-config", "--debug")
        assert "Traceback" in capsys.readouterr().err


class TestFailOn:
    def test_threshold_controls_the_exit_code(self, project: Path) -> None:
        path = write(project / "o.json", DUPLICATE_IDS)
        assert fqg("check", "--openapi", path, "--no-config", "--fail-on", "critical") == 0
        assert fqg("check", "--openapi", path, "--no-config", "--fail-on", "high") == 1
        assert fqg("check", "--openapi", path, "--no-config", "--fail-on", "none") == 0

    def test_invalid_threshold_is_a_config_error(self, project: Path) -> None:
        assert fqg("check", "--openapi", write(project / "o.json", CLEAN), "--no-config", "--fail-on", "banana") == 2

    def test_min_severity_hides_findings_below(self, project: Path, capsys: pytest.CaptureFixture[str]) -> None:
        path = write(project / "o.json", spec({"/a": {"get": op()}}))
        fqg("check", "--openapi", path, "--no-config", "--format", "json", "--min-severity", "high")
        data = json.loads(capsys.readouterr().out)
        assert all(f["severity"] in {"HIGH", "CRITICAL"} for f in data["findings"])


class TestSelection:
    def test_select_runs_only_the_named_rules(self, project: Path, capsys: pytest.CaptureFixture[str]) -> None:
        path = write(project / "o.json", DUPLICATE_IDS)
        fqg("check", "--openapi", path, "--no-config", "--format", "json", "--select", "FQG101")
        data = json.loads(capsys.readouterr().out)
        assert {f["rule_id"] for f in data["findings"]} == {"FQG101"}

    def test_ignore_by_slug_and_id(self, project: Path) -> None:
        path = write(project / "o.json", DUPLICATE_IDS)
        assert fqg("check", "--openapi", path, "--no-config", "--ignore", "duplicate-operation-id") == 0
        assert fqg("check", "--openapi", path, "--no-config", "--ignore", "FQG101") == 0


class TestFormats:
    def test_json_is_valid_and_versioned(self, project: Path, capsys: pytest.CaptureFixture[str]) -> None:
        fqg("check", "--openapi", write(project / "o.json", DUPLICATE_IDS), "--no-config", "--format", "json")
        data = json.loads(capsys.readouterr().out)
        assert data["schema_version"] == "1" and data["tool"]["version"] == __version__

    def test_sarif_is_valid_json_with_the_right_version(
        self, project: Path, capsys: pytest.CaptureFixture[str]
    ) -> None:
        fqg("check", "--openapi", write(project / "o.json", DUPLICATE_IDS), "--no-config", "--format", "sarif")
        data = json.loads(capsys.readouterr().out)
        assert data["version"] == "2.1.0" and data["runs"][0]["tool"]["driver"]["name"]

    def test_output_file_is_written_and_stdout_stays_empty(
        self, project: Path, capsys: pytest.CaptureFixture[str]
    ) -> None:
        path = write(project / "o.json", CLEAN)
        assert fqg("check", "--openapi", path, "--no-config", "--format", "json", "-o", "r.json") == 0
        captured = capsys.readouterr()
        assert captured.out == "" and json.loads((project / "r.json").read_text("utf-8"))["schema_version"] == "1"
        assert "wrote json report" in captured.err

    def test_quiet_suppresses_the_notice(self, project: Path, capsys: pytest.CaptureFixture[str]) -> None:
        path = write(project / "o.json", CLEAN)
        fqg("check", "--openapi", path, "--no-config", "--format", "json", "-o", "r.json", "-q")
        assert capsys.readouterr().err == ""

    def test_yaml_input(self, project: Path) -> None:
        (project / "o.yaml").write_text(yaml.safe_dump(DUPLICATE_IDS), encoding="utf-8")
        assert fqg("check", "--openapi", "o.yaml", "--no-config") == 1

    def test_color_never_has_no_escape_codes(self, project: Path, capsys: pytest.CaptureFixture[str]) -> None:
        fqg("check", "--openapi", write(project / "o.json", DUPLICATE_IDS), "--no-config", "--color", "never")
        assert "\x1b[" not in capsys.readouterr().out

    def test_color_always_has_escape_codes(self, project: Path, capsys: pytest.CaptureFixture[str]) -> None:
        fqg("check", "--openapi", write(project / "o.json", DUPLICATE_IDS), "--no-config", "--color", "always")
        assert "\x1b[" in capsys.readouterr().out

    def test_verbose_adds_evidence(self, project: Path, capsys: pytest.CaptureFixture[str]) -> None:
        path = write(project / "o.json", DUPLICATE_IDS)
        fqg("check", "--openapi", path, "--no-config")
        brief = capsys.readouterr().out
        fqg("check", "--openapi", path, "--no-config", "-v")
        assert len(capsys.readouterr().out) > len(brief)


class TestOutputSafety:
    def test_refuses_to_overwrite_the_input(self, project: Path, capsys: pytest.CaptureFixture[str]) -> None:
        path = write(project / "o.json", CLEAN)
        before = (project / "o.json").read_text("utf-8")
        assert fqg("check", "--openapi", path, "--no-config", "-o", path) == 2
        assert (project / "o.json").read_text("utf-8") == before
        assert "refusing to overwrite" in capsys.readouterr().err

    def test_refuses_to_overwrite_either_compared_file(self, project: Path) -> None:
        a, b = write(project / "a.json", CLEAN), write(project / "b.json", CLEAN)
        assert fqg("compare", "--base", a, "--target", b, "--no-config", "-o", b) == 2
        assert fqg("compare", "--base", a, "--target", b, "--no-config", "-o", "./a.json") == 2

    def test_output_to_a_directory_is_an_error(self, project: Path) -> None:
        (project / "out").mkdir()
        assert fqg("check", "--openapi", write(project / "o.json", CLEAN), "--no-config", "-o", "out") == 2

    def test_unwritable_output_is_an_error_not_a_traceback(
        self, project: Path, capsys: pytest.CaptureFixture[str]
    ) -> None:
        code = fqg("check", "--openapi", write(project / "o.json", CLEAN), "--no-config", "-o", "missing-dir/r.txt")
        assert code == 2 and "cannot write report" in capsys.readouterr().err

    def test_input_is_never_modified_on_normal_runs(self, project: Path) -> None:
        path = write(project / "o.json", DUPLICATE_IDS)
        before = (project / "o.json").read_bytes()
        fqg("check", "--openapi", path, "--no-config")
        assert (project / "o.json").read_bytes() == before


class TestConfigurationFiles:
    def test_pyproject_is_discovered(self, project: Path) -> None:
        (project / "pyproject.toml").write_text('[tool.fqg]\nfail-on = "critical"\n', encoding="utf-8")
        assert fqg("check", "--openapi", write(project / "o.json", DUPLICATE_IDS)) == 0

    def test_no_config_ignores_it(self, project: Path) -> None:
        (project / "pyproject.toml").write_text('[tool.fqg]\nfail-on = "critical"\n', encoding="utf-8")
        assert fqg("check", "--openapi", write(project / "o.json", DUPLICATE_IDS), "--no-config") == 1

    def test_cli_overrides_config(self, project: Path) -> None:
        (project / "pyproject.toml").write_text('[tool.fqg]\nfail-on = "critical"\n', encoding="utf-8")
        assert fqg("check", "--openapi", write(project / "o.json", DUPLICATE_IDS), "--fail-on", "high") == 1

    def test_invalid_config_is_exit_two_with_a_clear_message(
        self, project: Path, capsys: pytest.CaptureFixture[str]
    ) -> None:
        (project / "pyproject.toml").write_text('[tool.fqg]\nfail-on = "banana"\nbogus = 1\n', encoding="utf-8")
        assert fqg("check", "--openapi", write(project / "o.json", CLEAN)) == 2
        assert "fail-on" in capsys.readouterr().err

    def test_explicit_config_file_with_top_level_keys(self, project: Path) -> None:
        (project / "fqg.toml").write_text('fail-on = "none"\n', encoding="utf-8")
        path = write(project / "o.json", DUPLICATE_IDS)
        assert fqg("check", "--openapi", path, "--config", "fqg.toml") == 0

    def test_missing_explicit_config_is_an_error(self, project: Path) -> None:
        assert fqg("check", "--openapi", write(project / "o.json", CLEAN), "--config", "nope.toml") == 2

    def test_justified_exclusion_removes_the_gate_failure(
        self, project: Path, capsys: pytest.CaptureFixture[str]
    ) -> None:
        (project / "pyproject.toml").write_text(
            '[[tool.fqg.exclude]]\nrule = "duplicate-operation-id"\npath = "/b"\nreason = "legacy alias kept for one release"\n'
            '[[tool.fqg.exclude]]\nrule = "duplicate-operation-id"\npath = "/a"\nreason = "legacy alias kept for one release"\n',
            encoding="utf-8",
        )
        assert fqg("check", "--openapi", write(project / "o.json", DUPLICATE_IDS), "--format", "json") == 0
        data = json.loads(capsys.readouterr().out)
        assert "duplicate-operation-id" not in {f["slug"] for f in data["findings"]}
        assert data["summary"]["suppressed_total"] == len(data["suppressed"]) > 0
        assert data["suppressed"][0]["suppression"]["reason"] == "legacy alias kept for one release"


class TestCompareCommand:
    def test_breaking_change_exit_one(self, project: Path, capsys: pytest.CaptureFixture[str]) -> None:
        a = write(project / "a.json", CLEAN)
        b = write(project / "b.json", spec({}))
        assert fqg("compare", "--base", a, "--target", b, "--no-config") == 1
        assert "endpoint-removed" in capsys.readouterr().out

    def test_additions_pass_the_default_gate(self, project: Path) -> None:
        a = write(project / "a.json", spec({}))
        b = write(project / "b.json", CLEAN)
        assert fqg("compare", "--base", a, "--target", b, "--no-config") == 0

    def test_fail_on_info_fails_on_any_change(self, project: Path) -> None:
        a = write(project / "a.json", spec({}))
        b = write(project / "b.json", CLEAN)
        assert fqg("compare", "--base", a, "--target", b, "--no-config", "--fail-on", "info") == 1

    def test_json_contains_both_documents(self, project: Path, capsys: pytest.CaptureFixture[str]) -> None:
        a = write(project / "a.json", CLEAN)
        b = write(project / "b.json", spec({}))
        fqg("compare", "--base", a, "--target", b, "--no-config", "--format", "json")
        data = json.loads(capsys.readouterr().out)
        assert data["mode"] == "compare" and data["base"]["file"].endswith("a.json")
        assert data["findings"][0]["change_class"] == "breaking"

    def test_missing_target(self, project: Path) -> None:
        assert fqg("compare", "--base", write(project / "a.json", CLEAN), "--target", "nope.json", "--no-config") == 2


class TestInformationalCommands:
    def test_rules_lists_everything(self, capsys: pytest.CaptureFixture[str]) -> None:
        assert fqg("rules") == 0
        out = capsys.readouterr().out
        assert "FQG101" in out and "FQG301" in out and "[off by default]" in out and "[needs --app]" in out

    def test_rules_json_and_category_filter(self, capsys: pytest.CaptureFixture[str]) -> None:
        assert fqg("rules", "--format", "json", "--category", "security") == 0
        data = json.loads(capsys.readouterr().out)
        assert data and {r["category"] for r in data} == {"security"}

    def test_explain_by_id_and_slug(self, capsys: pytest.CaptureFixture[str]) -> None:
        assert fqg("explain", "FQG101") == 0
        by_id = capsys.readouterr().out
        assert fqg("explain", "duplicate-operation-id") == 0
        assert capsys.readouterr().out == by_id and "How to fix" in by_id

    def test_explain_unknown(self, capsys: pytest.CaptureFixture[str]) -> None:
        assert fqg("explain", "FQG999") == 2
        assert "FQG999" in capsys.readouterr().err

    def test_schema_prints_valid_json_schema(self, capsys: pytest.CaptureFixture[str]) -> None:
        assert fqg("schema") == 0
        assert json.loads(capsys.readouterr().out)["properties"]["schema_version"]

    def test_version(self, capsys: pytest.CaptureFixture[str]) -> None:
        with pytest.raises(SystemExit) as info:
            fqg("--version")
        assert info.value.code == 0 and __version__ in capsys.readouterr().out


@pytest.mark.fastapi
class TestAppMode:
    def test_warns_that_importing_executes_code(self, capsys: pytest.CaptureFixture[str]) -> None:
        pytest.importorskip("fastapi")
        code = fqg("check", "--app", "clean_app:app", "--app-dir", str(APPS), "--no-config", "--fail-on", "critical")
        assert code == 0 and "executes that module's top-level code" in capsys.readouterr().err

    def test_quiet_silences_the_warning(self, capsys: pytest.CaptureFixture[str]) -> None:
        pytest.importorskip("fastapi")
        fqg("check", "--app", "clean_app:app", "--app-dir", str(APPS), "--no-config", "-q")
        assert capsys.readouterr().err == ""

    def test_messy_app_fails_the_gate(self) -> None:
        pytest.importorskip("fastapi")
        assert fqg("check", "--app", "messy_app:app", "--app-dir", str(APPS), "--no-config", "-q") == 1

    def test_import_failure_exits_two(self, project: Path, capsys: pytest.CaptureFixture[str]) -> None:
        pytest.importorskip("fastapi")
        (project / "broken.py").write_text("raise RuntimeError('boom')\n", encoding="utf-8")
        assert fqg("check", "--app", "broken:app", "--app-dir", str(project), "--no-config", "-q") == 2
        assert "boom" in capsys.readouterr().err

    def test_source_and_app_are_mutually_exclusive(self) -> None:
        with pytest.raises(SystemExit) as info:
            fqg("check", "--app", "a:b", "--openapi", "x.json")
        assert info.value.code == 2


class TestInstalledEntryPoints:
    def test_module_invocation(self, project: Path) -> None:
        result = subprocess.run(
            [sys.executable, "-m", "fastapi_quality_gate", "--version"],
            capture_output=True,
            text=True,
            check=False,
            timeout=60,
        )
        assert result.returncode == 0 and __version__ in result.stdout

    def test_console_scripts_are_registered(self) -> None:
        """Check the installed metadata, not where the installer happened to put the launchers."""
        from importlib.metadata import entry_points

        scripts = {ep.name: ep.value for ep in entry_points(group="console_scripts")}
        assert scripts["fqg"] == "fastapi_quality_gate.cli:main"
        assert scripts["fastapi-quality-gate"] == "fastapi_quality_gate.cli:main"
