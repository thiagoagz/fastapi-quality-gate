"""Configuration parsing and validation."""

from __future__ import annotations

from pathlib import Path
from typing import Any

import pytest

from fastapi_quality_gate import Config, ConfigError, Severity, load_config
from fastapi_quality_gate.config import find_pyproject, parse_config
from fastapi_quality_gate.rules import all_metas

METAS = all_metas()


def parse(table: dict[str, Any]) -> Config:
    return parse_config(table, METAS)


def test_defaults_are_safe_and_reasonable() -> None:
    config = Config()
    assert config.fail_on is Severity.HIGH
    assert config.min_severity is Severity.INFO
    assert config.max_input_bytes == 10 * 1024 * 1024
    assert config.policies.require_security == "off"
    assert config.exclusions == ()


def test_full_valid_configuration() -> None:
    config = parse(
        {
            "fail-on": "medium",
            "min-severity": "low",
            "max-input-bytes": 5000,
            "rules": {
                "duplicate-operation-id": True,
                "missing-description": False,
                "FQG204": "high",
                "sensitive-schema-fields": {"severity": "critical", "extra-pii-names": ["rg"]},
            },
            "policies": {
                "require-security": "mutating",
                "public-operations": ["POST /token"],
                "allowed-methods": ["GET", "post"],
            },
            "exclude": [{"rule": "missing-description", "path": "/internal/*", "reason": "documented elsewhere"}],
        }
    )
    assert config.fail_on is Severity.MEDIUM
    assert config.min_severity is Severity.LOW
    assert config.max_input_bytes == 5000
    assert config.setting("missing-description").enabled is False
    assert config.setting("sensitive-query-parameter").severity is Severity.HIGH  # via the id FQG204
    assert config.setting("sensitive-schema-fields").severity is Severity.CRITICAL
    assert config.setting("sensitive-schema-fields").options == {"extra-pii-names": ["rg"]}
    assert config.policies.allowed_methods == ("get", "post")
    assert config.exclusions[0].reason == "documented elsewhere"


def test_fail_on_none_disables_the_gate() -> None:
    assert parse({"fail-on": "none"}).fail_on is None


def test_rule_default_enabled_is_respected_and_overridable() -> None:
    meta = METAS["missing-summary"]
    assert not Config().is_enabled(meta)
    assert parse({"rules": {"missing-summary": True}}).is_enabled(meta)


@pytest.mark.parametrize(
    ("table", "message"),
    [
        ({"fial-on": "high"}, "unknown key 'fial-on'.*Did you mean 'fail-on'"),
        ({"fail-on": "urgent"}, "unknown severity 'urgent'"),
        ({"fail-on": 3}, "expected a severity name or 'none'"),
        ({"max-input-bytes": 0}, "must be positive"),
        ({"max-input-bytes": True}, "got a boolean"),
        ({"max-input-bytes": "big"}, "expected an integer"),
        (
            {"rules": {"duplicate-operation-idd": True}},
            "unknown rule 'duplicate-operation-idd'.*Did you mean 'duplicate-operation-id'",
        ),
        ({"rules": {"duplicate-operation-id": 5}}, "expected true/false"),
        ({"rules": {"duplicate-operation-id": {"bogus": 1}}}, "unknown option 'bogus'"),
        ({"rules": {"sensitive-schema-fields": {"ignore": "no-list"}}}, "list of strings"),
        ({"rules": {"sensitive-schema-fields": {"ignore": [1]}}}, "list of strings"),
        ({"rules": []}, "expected a table"),
        ({"policies": {"require-security": "sometimes"}}, "is not valid"),
        ({"policies": {"allowed-methods": ["fetch"]}}, "not an HTTP method"),
        ({"policies": {"bogus": 1}}, "unknown key 'bogus'"),
        ({"exclude": [{"rule": "missing-description", "path": "/a"}]}, "missing required key 'reason'"),
        ({"exclude": [{"rule": "missing-description", "path": "/a", "reason": "  "}]}, "non-empty justification"),
        ({"exclude": [{"rule": "missing-description", "reason": "because"}]}, "scope the exclusion"),
        ({"exclude": [{"rule": "nope", "path": "/a", "reason": "r"}]}, "unknown rule 'nope'"),
        (
            {"exclude": [{"rule": "missing-description", "path": "/a", "reason": "r", "color": 1}]},
            "unknown key 'color'",
        ),
        ({"exclude": {"rule": "x"}}, "array of tables"),
    ],
)
def test_invalid_configuration_gives_clear_errors(table: dict[str, Any], message: str) -> None:
    with pytest.raises(ConfigError, match=message):
        parse(table)


def test_cli_style_overrides() -> None:
    config = Config().with_overrides(fail_on=None, min_severity=Severity.MEDIUM, enable={"missing-summary": True})
    assert config.fail_on is None
    assert config.min_severity is Severity.MEDIUM
    assert config.setting("missing-summary").enabled is True
    assert Config().with_overrides().fail_on is Severity.HIGH  # "keep" is the default


class TestLoading:
    def write(self, path: Path, text: str) -> Path:
        path.write_text(text, encoding="utf-8")
        return path

    def test_reads_tool_fqg_from_pyproject(self, tmp_path: Path) -> None:
        file = self.write(
            tmp_path / "pyproject.toml", '[tool.fqg]\nfail-on = "low"\n[tool.fqg.rules]\nmissing-description = false\n'
        )
        config = load_config(file, METAS)
        assert config.fail_on is Severity.LOW
        assert config.source == str(file)

    def test_pyproject_without_table_is_an_error_when_explicit(self, tmp_path: Path) -> None:
        file = self.write(tmp_path / "pyproject.toml", "[tool.other]\nx = 1\n")
        with pytest.raises(ConfigError, match=r"no \[tool.fqg\]"):
            load_config(file, METAS)

    def test_standalone_toml_uses_top_level_keys(self, tmp_path: Path) -> None:
        file = self.write(tmp_path / "fqg.toml", 'fail-on = "critical"\n')
        assert load_config(file, METAS).fail_on is Severity.CRITICAL

    def test_discovery_walks_up_and_skips_unrelated_pyprojects(self, tmp_path: Path) -> None:
        self.write(tmp_path / "pyproject.toml", '[tool.fqg]\nfail-on = "low"\n')
        inner = tmp_path / "sub" / "deeper"
        inner.mkdir(parents=True)
        self.write(tmp_path / "sub" / "pyproject.toml", "[project]\nname = 'x'\n")
        assert find_pyproject(inner) == tmp_path / "pyproject.toml"
        assert load_config(None, METAS, search_from=inner).fail_on is Severity.LOW

    def test_no_configuration_means_defaults(self, tmp_path: Path) -> None:
        assert load_config(None, METAS, search_from=tmp_path).fail_on is Severity.HIGH

    def test_missing_explicit_file(self, tmp_path: Path) -> None:
        with pytest.raises(ConfigError, match="not found"):
            load_config(tmp_path / "nope.toml", METAS)

    def test_invalid_toml(self, tmp_path: Path) -> None:
        file = self.write(tmp_path / "fqg.toml", "fail-on = = high")
        with pytest.raises(ConfigError, match="invalid TOML"):
            load_config(file, METAS)

    def test_errors_name_the_file(self, tmp_path: Path) -> None:
        file = self.write(tmp_path / "fqg.toml", "bogus = 1\n")
        with pytest.raises(ConfigError, match=r"fqg\.toml"):
            load_config(file, METAS)
