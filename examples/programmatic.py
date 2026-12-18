"""Use FastAPI Quality Gate as a library.

Run from the repository root::

    python examples/programmatic.py
"""

from __future__ import annotations

import sys
from pathlib import Path

from fastapi_quality_gate import QualityGate, Severity, load_config
from fastapi_quality_gate.rules import all_metas

HERE = Path(__file__).resolve().parent


def main() -> int:
    config = load_config(HERE / "shop_api" / "pyproject.toml", all_metas())
    gate = QualityGate(config)

    document = {
        "openapi": "3.1.0",
        "info": {"title": "Demo", "version": "1.0.0"},
        "paths": {
            "/a": {"get": {"operationId": "dup", "responses": {"200": {"description": "ok"}}}},
            "/b": {"get": {"operationId": "dup", "responses": {"200": {"description": "ok"}}}},
        },
    }
    report = gate.analyze_openapi(document)
    for finding in report.findings:
        print(f"{finding.severity.name:<8} {finding.rule_id} {finding.message}")

    newer = {**document, "paths": {"/a": document["paths"]["/a"]}}
    changes = gate.compare(document, newer)
    for finding in changes.findings:
        print(f"{finding.change_class.value if finding.change_class else '-':<22} {finding.message}")

    return report.exit_code(config.fail_on) or changes.exit_code(Severity.HIGH)


if __name__ == "__main__":
    sys.exit(main())
