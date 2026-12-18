"""Reproducible benchmark: how analysis and comparison scale with API size.

Usage::

    python benchmarks/bench.py                       # default sizes, 5 repetitions
    python benchmarks/bench.py --sizes 100 1000 --repeat 3 --json results.json

The synthetic API is generated deterministically (no randomness): every resource
has three operations, a parameter, a request body and typed responses that
reference shared component schemas, plus a security requirement.  Numbers are
*measurements on the machine that ran this script*; see docs/BENCHMARKS.md for
the machine and the results that were recorded.
"""

from __future__ import annotations

import argparse
import copy
import gc
import json
import platform
import statistics
import sys
import time
import tracemalloc
from pathlib import Path
from typing import Any

from fastapi_quality_gate import QualityGate, __version__
from fastapi_quality_gate.document import load_file


def build_document(operations: int) -> dict[str, Any]:
    """Return an OpenAPI 3.1 document with (about) ``operations`` operations."""
    resources = max(1, operations // 3)
    schemas: dict[str, Any] = {}
    paths: dict[str, Any] = {}
    for i in range(resources):
        model = f"Resource{i}"
        schemas[model] = {
            "type": "object",
            "required": ["id", "name"],
            "properties": {
                "id": {"type": "integer"},
                "name": {"type": "string", "maxLength": 100},
                "tags": {"type": "array", "items": {"type": "string"}},
                "owner": {"$ref": f"#/components/schemas/Owner{i % 20}"},
                "status": {"enum": ["new", "active", "archived"]},
            },
        }
        ref = {"$ref": f"#/components/schemas/{model}"}
        id_param = {"name": "id", "in": "path", "required": True, "schema": {"type": "integer"}}
        ok = {"description": "OK", "content": {"application/json": {"schema": ref}}}
        paths[f"/resource{i}/{{id}}"] = {
            "get": {
                "operationId": f"get_resource{i}",
                "summary": f"Get resource {i}",
                "description": "Return one resource.",
                "parameters": [id_param],
                "responses": {"200": ok, "404": {"description": "Not found"}},
                "security": [{"bearer": []}],
            },
            "put": {
                "operationId": f"update_resource{i}",
                "summary": f"Update resource {i}",
                "description": "Replace one resource.",
                "parameters": [id_param],
                "requestBody": {"required": True, "content": {"application/json": {"schema": ref}}},
                "responses": {"200": ok, "401": {"description": "Unauthorized"}, "403": {"description": "Forbidden"}},
                "security": [{"bearer": []}],
            },
            "delete": {
                "operationId": f"delete_resource{i}",
                "summary": f"Delete resource {i}",
                "description": "Delete one resource.",
                "parameters": [id_param],
                "responses": {"204": {"description": "Deleted"}, "401": {"description": "Unauthorized"}},
                "security": [{"bearer": []}],
            },
        }
    for j in range(20):
        schemas[f"Owner{j}"] = {"type": "object", "properties": {"email": {"type": "string", "format": "email"}}}
    return {
        "openapi": "3.1.0",
        "info": {"title": f"Synthetic API ({operations} operations)", "version": "1.0.0"},
        "servers": [{"url": "https://api.example.com"}],
        "paths": paths,
        "components": {"schemas": schemas, "securitySchemes": {"bearer": {"type": "http", "scheme": "bearer"}}},
    }


def mutate(document: dict[str, Any]) -> dict[str, Any]:
    """A realistic next version: some removals, a tightened constraint, a new required parameter."""
    target = copy.deepcopy(document)
    paths = target["paths"]
    for number, path in enumerate(list(paths)):
        if number % 50 == 0:
            del paths[path]["delete"]
        elif number % 50 == 1:
            paths[path]["get"]["parameters"].append(
                {"name": "view", "in": "query", "required": True, "schema": {"type": "string"}}
            )
    for name, schema in target["components"]["schemas"].items():
        if name.startswith("Resource") and int(name[8:]) % 25 == 0:
            schema["properties"]["name"]["maxLength"] = 50
    return target


def timed(function: Any, repeat: int) -> list[float]:
    samples = []
    for _ in range(repeat):
        gc.collect()
        started = time.perf_counter()
        function()
        samples.append(time.perf_counter() - started)
    return samples


def peak_mib(function: Any) -> float:
    gc.collect()
    tracemalloc.start()
    try:
        function()
        return tracemalloc.get_traced_memory()[1] / (1024 * 1024)
    finally:
        tracemalloc.stop()


def measure(operations: int, repeat: int, workdir: Path, yaml_too: bool) -> dict[str, Any]:
    document = build_document(operations)
    target = mutate(document)
    base_file, target_file = workdir / f"base_{operations}.json", workdir / f"target_{operations}.json"
    base_file.write_text(json.dumps(document), encoding="utf-8")
    target_file.write_text(json.dumps(target), encoding="utf-8")
    size_bytes = base_file.stat().st_size
    gate = QualityGate()
    actual = sum(1 for item in document["paths"].values() for key in item if key in {"get", "put", "delete"})

    result: dict[str, Any] = {"operations": actual, "document_bytes": size_bytes}
    load = timed(lambda: load_file(base_file), repeat)
    analyze = timed(lambda: gate.analyze_openapi(base_file), repeat)
    compare = timed(lambda: gate.compare(base_file, target_file), repeat)
    for label, samples in (("load", load), ("analyze", analyze), ("compare", compare)):
        result[f"{label}_median_s"] = statistics.median(samples)
        result[f"{label}_min_s"] = min(samples)
        result[f"{label}_max_s"] = max(samples)
    result["analyze_peak_mib"] = peak_mib(lambda: gate.analyze_openapi(base_file))
    result["compare_peak_mib"] = peak_mib(lambda: gate.compare(base_file, target_file))
    report = gate.analyze_openapi(base_file)
    result["analyze_findings"] = len(report.findings)
    result["compare_findings"] = len(gate.compare(base_file, target_file).findings)
    if yaml_too:
        import yaml

        yaml_file = workdir / f"base_{operations}.yaml"
        yaml_file.write_text(yaml.safe_dump(document, sort_keys=False), encoding="utf-8")
        result["yaml_bytes"] = yaml_file.stat().st_size
        result["analyze_yaml_median_s"] = statistics.median(
            timed(lambda: gate.analyze_openapi(yaml_file), max(1, repeat // 2))
        )
    return result


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--sizes", type=int, nargs="+", default=[100, 500, 1000, 5000, 10000])
    parser.add_argument("--repeat", type=int, default=5)
    parser.add_argument("--yaml", action="store_true", help="also time YAML loading (slow for large documents)")
    parser.add_argument("--json", metavar="FILE", help="write raw results as JSON")
    parser.add_argument("--workdir", metavar="DIR", default=str(Path(__file__).parent / ".work"))
    args = parser.parse_args(argv)
    workdir = Path(args.workdir)
    workdir.mkdir(parents=True, exist_ok=True)

    environment = {
        "fqg": __version__,
        "python": platform.python_version(),
        "implementation": platform.python_implementation(),
        "platform": platform.platform(),
        "processor": platform.processor(),
    }
    results = []
    print(f"fqg {__version__} | Python {environment['python']} | {environment['platform']}")
    header = (
        f"{'ops':>7} {'size MiB':>9} {'load s':>8} {'analyze s':>10} {'compare s':>10} "
        f"{'an. peak MiB':>13} {'cmp peak MiB':>13}"
    )
    print(header)
    print("-" * len(header))
    for size in args.sizes:
        row = measure(size, args.repeat, workdir, args.yaml)
        results.append(row)
        print(
            f"{row['operations']:>7} {row['document_bytes'] / 1048576:>9.2f} {row['load_median_s']:>8.3f} "
            f"{row['analyze_median_s']:>10.3f} {row['compare_median_s']:>10.3f} "
            f"{row['analyze_peak_mib']:>13.1f} {row['compare_peak_mib']:>13.1f}"
        )
    if args.json:
        Path(args.json).write_text(
            json.dumps({"environment": environment, "repeat": args.repeat, "results": results}, indent=2),
            encoding="utf-8",
        )
    for path in workdir.glob("*_*.*"):
        path.unlink()
    return 0


if __name__ == "__main__":
    sys.exit(main())
