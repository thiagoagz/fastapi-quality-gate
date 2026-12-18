"""The shipped examples and generated documentation must keep working."""

from __future__ import annotations

import runpy
import subprocess
import sys
from pathlib import Path

import pytest
import yaml

from fastapi_quality_gate import QualityGate, load_config
from fastapi_quality_gate.rules import all_metas

ROOT = Path(__file__).resolve().parents[2]
EXAMPLES = ROOT / "examples"


def test_example_configuration_is_valid_and_effective() -> None:
    config = load_config(EXAMPLES / "shop_api" / "pyproject.toml", all_metas())
    assert config.fail_on is not None and config.fail_on.name == "HIGH"
    assert config.policies.require_security == "mutating"
    assert [e.rule for e in config.exclusions] == ["route-not-in-schema"]


def test_programmatic_example_runs(capsys: pytest.CaptureFixture[str]) -> None:
    with pytest.raises(SystemExit) as info:
        sys.exit(runpy.run_path(str(EXAMPLES / "programmatic.py"), run_name="__main__")["main"]())
    assert info.value.code == 1  # the demo document has a duplicate operationId and a removed endpoint
    out = capsys.readouterr().out
    assert "FQG101" in out and "was removed" in out


def test_custom_rule_example_runs(capsys: pytest.CaptureFixture[str]) -> None:
    namespace = runpy.run_path(str(EXAMPLES / "custom_rule.py"))
    assert namespace["main"]() == 1
    assert "has no tags" in capsys.readouterr().out


@pytest.mark.fastapi
def test_example_app_passes_its_own_gate() -> None:
    pytest.importorskip("fastapi")
    from fastapi_quality_gate.integrations.fastapi import load_app

    config = load_config(EXAMPLES / "shop_api" / "pyproject.toml", all_metas())
    app = load_app("app:app", app_dir=str(EXAMPLES / "shop_api"))
    report = QualityGate(config).analyze_app(app, name="app:app")
    assert report.exit_code(config.fail_on) == 0


@pytest.mark.parametrize("name", ["github-actions.yml", "gitlab-ci.yml"])
def test_ci_examples_are_valid_yaml(name: str) -> None:
    assert isinstance(yaml.safe_load((EXAMPLES / "ci" / name).read_text("utf-8")), dict)


def test_workflows_are_valid_yaml_and_pin_nothing_floating() -> None:
    for workflow in (ROOT / ".github" / "workflows").glob("*.yml"):
        data = yaml.safe_load(workflow.read_text("utf-8"))
        assert "jobs" in data, workflow.name
        for job in data["jobs"].values():
            for step in job.get("steps", []):
                uses = step.get("uses")
                if uses:
                    assert "@" in uses and not uses.endswith(("@main", "@master")), f"{workflow.name}: {uses}"


def test_generated_rule_docs_are_in_sync() -> None:
    result = subprocess.run(
        [sys.executable, str(ROOT / "scripts" / "generate_rule_docs.py"), "--check"],
        capture_output=True,
        text=True,
        check=False,
        timeout=60,
    )
    assert result.returncode == 0, result.stderr
