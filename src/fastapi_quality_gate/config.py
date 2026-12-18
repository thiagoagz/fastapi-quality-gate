"""Configuration model, TOML loading and validation.

Configuration lives in ``[tool.fqg]`` of ``pyproject.toml`` (or in a standalone
TOML file passed with ``--config``).  Every key is validated; unknown keys and
wrong types produce a :class:`~fastapi_quality_gate.errors.ConfigError` that
says what is wrong and, when possible, what was probably meant.
"""

from __future__ import annotations

import difflib
import tomllib
from collections.abc import Mapping
from dataclasses import dataclass, field, replace
from pathlib import Path
from typing import Any

from fastapi_quality_gate.document import DEFAULT_MAX_INPUT_BYTES, HTTP_METHODS
from fastapi_quality_gate.errors import ConfigError
from fastapi_quality_gate.models import OptionSpec, RuleMeta, Severity

REQUIRE_SECURITY_MODES = ("off", "mutating", "all")
_TOP_KEYS = {"fail-on", "min-severity", "max-input-bytes", "rules", "policies", "exclude"}
_POLICY_KEYS = {"require-security", "public-operations", "allowed-methods"}
_EXCLUDE_KEYS = {"rule", "reason", "path", "method", "pointer"}


@dataclass(frozen=True)
class RuleSetting:
    """User overrides for one rule."""

    enabled: bool | None = None
    severity: Severity | None = None
    options: Mapping[str, Any] = field(default_factory=dict)


@dataclass(frozen=True)
class Exclusion:
    """A *justified* suppression of findings (the reason is mandatory)."""

    rule: str
    reason: str
    path: str | None = None
    method: str | None = None
    pointer: str | None = None


@dataclass(frozen=True)
class Policies:
    """Team policies that turn heuristics into enforceable rules."""

    require_security: str = "off"
    public_operations: tuple[str, ...] = ()
    allowed_methods: tuple[str, ...] | None = None


@dataclass(frozen=True)
class Config:
    """Effective configuration for one run."""

    fail_on: Severity | None = Severity.HIGH
    min_severity: Severity = Severity.INFO
    max_input_bytes: int = DEFAULT_MAX_INPUT_BYTES
    rules: Mapping[str, RuleSetting] = field(default_factory=dict)
    policies: Policies = field(default_factory=Policies)
    exclusions: tuple[Exclusion, ...] = ()
    source: str | None = None

    def setting(self, slug: str) -> RuleSetting:
        """Return the (possibly empty) setting for a rule slug."""
        return self.rules.get(slug, RuleSetting())

    def is_enabled(self, meta: RuleMeta) -> bool:
        """Whether ``meta`` runs, honouring the rule's default."""
        enabled = self.setting(meta.slug).enabled
        return meta.default_enabled if enabled is None else enabled

    def severity_override(self, meta: RuleMeta) -> Severity | None:
        """Configured severity for ``meta`` or ``None`` to use the default."""
        return self.setting(meta.slug).severity

    def option(self, meta: RuleMeta, name: str) -> Any:
        """Return an option value (configured or the declared default)."""
        spec = meta.options[name]
        return self.setting(meta.slug).options.get(name, spec.default)

    def with_overrides(
        self,
        *,
        fail_on: Severity | str | None = "keep",
        min_severity: Severity | None = None,
        enable: Mapping[str, bool] | None = None,
    ) -> Config:
        """Return a copy with command-line overrides applied."""
        updated = self
        if fail_on != "keep":
            updated = replace(updated, fail_on=fail_on)  # type: ignore[arg-type]
        if min_severity is not None:
            updated = replace(updated, min_severity=min_severity)
        if enable:
            rules = dict(updated.rules)
            for slug, flag in enable.items():
                current = rules.get(slug, RuleSetting())
                rules[slug] = replace(current, enabled=flag)
            updated = replace(updated, rules=rules)
        return updated


# --------------------------------------------------------------------------
# Parsing
# --------------------------------------------------------------------------


def _suggest(name: str, options: set[str] | list[str]) -> str:
    close = difflib.get_close_matches(name, list(options), n=1)
    return f" Did you mean {close[0]!r}?" if close else ""


def _check_keys(table: Mapping[str, Any], allowed: set[str], where: str) -> None:
    for key in table:
        if key not in allowed:
            raise ConfigError(
                f"{where}: unknown key {key!r}.{_suggest(key, allowed)} Allowed keys: {', '.join(sorted(allowed))}"
            )


def _expect(value: Any, expected: type | tuple[type, ...], where: str, label: str) -> Any:
    if isinstance(value, bool) and expected in (int, (int,)):
        raise ConfigError(f"{where}: expected {label}, got a boolean")
    if not isinstance(value, expected):
        raise ConfigError(f"{where}: expected {label}, got {type(value).__name__}")
    return value


def _str_list(value: Any, where: str) -> tuple[str, ...]:
    _expect(value, list, where, "a list of strings")
    for item in value:
        _expect(item, str, where, "a list of strings")
    return tuple(value)


def _check_option(spec: OptionSpec, value: Any, where: str) -> Any:
    if spec.type == "bool":
        return _expect(value, bool, where, "a boolean")
    if spec.type == "int":
        return _expect(value, int, where, "an integer")
    if spec.type == "str":
        return _expect(value, str, where, "a string")
    if spec.type == "list[str]":
        return list(_str_list(value, where))
    raise AssertionError(f"unsupported option type {spec.type}")  # pragma: no cover


def _parse_fail_on(value: Any, where: str) -> Severity | None:
    _expect(value, str, where, "a severity name or 'none'")
    return None if value.strip().lower() == "none" else Severity.parse(value)


def resolve_rule_name(name: str, known: Mapping[str, RuleMeta]) -> RuleMeta:
    """Resolve a rule slug or id (case-insensitive id) to its metadata."""
    if name in known:
        return known[name]
    for meta in known.values():
        if meta.id.lower() == name.lower():
            return meta
    pool = [m.slug for m in known.values()] + [m.id for m in known.values()]
    raise ConfigError(f"unknown rule {name!r}.{_suggest(name, pool)} Run 'fqg rules' to list all rules.")


def _parse_rules(table: Any, known: Mapping[str, RuleMeta], where: str) -> dict[str, RuleSetting]:
    _expect(table, dict, where, "a table")
    result: dict[str, RuleSetting] = {}
    for raw_name, raw in table.items():
        meta = resolve_rule_name(raw_name, known)
        here = f"{where}.{raw_name}"
        if isinstance(raw, bool):
            result[meta.slug] = RuleSetting(enabled=raw)
        elif isinstance(raw, str):
            result[meta.slug] = RuleSetting(severity=Severity.parse(raw))
        elif isinstance(raw, dict):
            reserved = {"enabled", "severity"}
            unknown = [k for k in raw if k not in reserved and k not in meta.options]
            if unknown:
                allowed = sorted(reserved | set(meta.options))
                raise ConfigError(
                    f"{here}: unknown option {unknown[0]!r}.{_suggest(unknown[0], allowed)} "
                    f"Allowed: {', '.join(allowed)}"
                )
            enabled = _expect(raw["enabled"], bool, f"{here}.enabled", "a boolean") if "enabled" in raw else None
            severity = (
                Severity.parse(_expect(raw["severity"], str, f"{here}.severity", "a severity name"))
                if "severity" in raw
                else None
            )
            options = {
                key: _check_option(meta.options[key], value, f"{here}.{key}")
                for key, value in raw.items()
                if key in meta.options
            }
            result[meta.slug] = RuleSetting(enabled, severity, options)
        else:
            raise ConfigError(f"{here}: expected true/false, a severity name or a table")
    return result


def _parse_policies(table: Any, where: str) -> Policies:
    _expect(table, dict, where, "a table")
    _check_keys(table, _POLICY_KEYS, where)
    mode = table.get("require-security", "off")
    _expect(mode, str, f"{where}.require-security", "a string")
    if mode not in REQUIRE_SECURITY_MODES:
        raise ConfigError(
            f"{where}.require-security: {mode!r} is not valid; use one of {', '.join(REQUIRE_SECURITY_MODES)}"
        )
    public = _str_list(table.get("public-operations", []), f"{where}.public-operations")
    allowed: tuple[str, ...] | None = None
    if "allowed-methods" in table:
        allowed = tuple(m.lower() for m in _str_list(table["allowed-methods"], f"{where}.allowed-methods"))
        for method in allowed:
            if method not in HTTP_METHODS:
                raise ConfigError(
                    f"{where}.allowed-methods: {method!r} is not an HTTP method. Use: {', '.join(HTTP_METHODS)}"
                )
    return Policies(mode, public, allowed)


def _parse_exclusions(items: Any, known: Mapping[str, RuleMeta], where: str) -> tuple[Exclusion, ...]:
    _expect(items, list, where, "an array of tables ([[...exclude]])")
    result: list[Exclusion] = []
    for index, item in enumerate(items):
        here = f"{where}[{index}]"
        _expect(item, dict, here, "a table")
        _check_keys(item, _EXCLUDE_KEYS, here)
        for required in ("rule", "reason"):
            if required not in item:
                raise ConfigError(f"{here}: missing required key {required!r}")
        reason = _expect(item["reason"], str, f"{here}.reason", "a string").strip()
        if not reason:
            raise ConfigError(f"{here}.reason: an exclusion needs a non-empty justification")
        meta = resolve_rule_name(_expect(item["rule"], str, f"{here}.rule", "a string"), known)
        path = _expect(item["path"], str, f"{here}.path", "a string") if "path" in item else None
        method = _expect(item["method"], str, f"{here}.method", "a string").lower() if "method" in item else None
        pointer = _expect(item["pointer"], str, f"{here}.pointer", "a string") if "pointer" in item else None
        if path is None and method is None and pointer is None:
            raise ConfigError(
                f"{here}: scope the exclusion with path, method or pointer. "
                f"To disable {meta.slug!r} everywhere, set it to false under [rules]."
            )
        result.append(Exclusion(meta.slug, reason, path, method, pointer))
    return tuple(result)


def parse_config(table: Mapping[str, Any], known: Mapping[str, RuleMeta], origin: str | None = None) -> Config:
    """Validate a configuration table and build a :class:`Config`."""
    where = origin or "configuration"
    _check_keys(table, _TOP_KEYS, where)
    config = Config(source=origin)
    if "fail-on" in table:
        config = replace(config, fail_on=_parse_fail_on(table["fail-on"], f"{where}: fail-on"))
    if "min-severity" in table:
        value = _expect(table["min-severity"], str, f"{where}: min-severity", "a severity name")
        config = replace(config, min_severity=Severity.parse(value))
    if "max-input-bytes" in table:
        limit = _expect(table["max-input-bytes"], int, f"{where}: max-input-bytes", "an integer")
        if limit <= 0:
            raise ConfigError(f"{where}: max-input-bytes must be positive")
        config = replace(config, max_input_bytes=limit)
    if "rules" in table:
        config = replace(config, rules=_parse_rules(table["rules"], known, f"{where}: rules"))
    if "policies" in table:
        config = replace(config, policies=_parse_policies(table["policies"], f"{where}: policies"))
    if "exclude" in table:
        config = replace(config, exclusions=_parse_exclusions(table["exclude"], known, f"{where}: exclude"))
    return config


def find_pyproject(start: Path) -> Path | None:
    """Return the nearest ``pyproject.toml`` (upwards from ``start``) with ``[tool.fqg]``."""
    for directory in (start, *start.parents):
        candidate = directory / "pyproject.toml"
        if candidate.is_file():
            try:
                data = tomllib.loads(candidate.read_text(encoding="utf-8"))
            except (OSError, UnicodeDecodeError, tomllib.TOMLDecodeError):
                continue
            if isinstance(data.get("tool"), dict) and "fqg" in data["tool"]:
                return candidate
    return None


def load_config(
    explicit: str | Path | None,
    known: Mapping[str, RuleMeta],
    *,
    search_from: Path | None = None,
) -> Config:
    """Load configuration from ``explicit`` or discover ``pyproject.toml``.

    Without a configuration file the defaults apply.
    """
    path: Path | None
    if explicit is not None:
        path = Path(explicit)
        if not path.is_file():
            raise ConfigError(f"{path}: configuration file not found")
    else:
        path = find_pyproject(search_from or Path.cwd())
        if path is None:
            return Config()
    try:
        data = tomllib.loads(path.read_text(encoding="utf-8"))
    except tomllib.TOMLDecodeError as exc:
        raise ConfigError(f"{path}: invalid TOML: {exc}") from exc
    except (OSError, UnicodeDecodeError) as exc:
        raise ConfigError(f"{path}: cannot read configuration: {exc}") from exc
    if path.name == "pyproject.toml":
        tool = data.get("tool")
        table = tool.get("fqg") if isinstance(tool, dict) else None
        if table is None:
            raise ConfigError(f"{path}: no [tool.fqg] table found")
        if not isinstance(table, dict):
            raise ConfigError(f"{path}: [tool.fqg] must be a table")
    else:
        table = data
    return parse_config(table, known, origin=str(path))
