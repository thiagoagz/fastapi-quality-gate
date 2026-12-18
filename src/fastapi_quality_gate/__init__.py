"""FastAPI Quality Gate: the quality control layer for FastAPI.

Analyse OpenAPI documents and FastAPI applications for structural problems,
security-policy violations and breaking contract changes.

Example:
    >>> from fastapi_quality_gate import QualityGate
    >>> gate = QualityGate()
    >>> report = gate.analyze_openapi("openapi.json")  # doctest: +SKIP
    >>> for finding in report.findings:  # doctest: +SKIP
    ...     print(finding.rule_id, finding.message)
"""

from fastapi_quality_gate._version import __version__
from fastapi_quality_gate.config import Config, Exclusion, Policies, RuleSetting, load_config, parse_config
from fastapi_quality_gate.engine import QualityGate
from fastapi_quality_gate.errors import (
    AppLoadError,
    ConfigError,
    FQGError,
    InputError,
    RuleExecutionError,
)
from fastapi_quality_gate.models import (
    Category,
    ChangeClass,
    Finding,
    FindingKind,
    Location,
    Report,
    RuleMeta,
    Severity,
)
from fastapi_quality_gate.rules.base import Rule

__all__ = [
    "AppLoadError",
    "Category",
    "ChangeClass",
    "Config",
    "ConfigError",
    "Exclusion",
    "FQGError",
    "Finding",
    "FindingKind",
    "InputError",
    "Location",
    "Policies",
    "QualityGate",
    "Report",
    "Rule",
    "RuleExecutionError",
    "RuleMeta",
    "RuleSetting",
    "Severity",
    "__version__",
    "load_config",
    "parse_config",
]
