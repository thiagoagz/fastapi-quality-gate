"""Run the test suite against several dependency combinations, each in a fresh venv.

Usage::

    python scripts/compat_matrix.py --workdir /tmp/fqg-matrix \
        "fastapi==0.115.14 pyyaml==6.0.3" "fastapi==0.143.5" "fastapi pyyaml"

Every argument is one combination: a space-separated list of pip requirements
installed *in addition to* the package under test and the test tools.  The
script prints one line per combination with the versions that were resolved and
the pytest summary, and writes ``matrix.json`` into the work directory.  It only
reports what actually ran; it never infers support for versions it did not test.
"""

from __future__ import annotations

import argparse
import json
import re
import subprocess
import sys
import venv
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
TEST_TOOLS = ["pytest>=8", "jsonschema>=4.23", "httpx>=0.27", "python-multipart>=0.0.9"]
TRACKED = ("fastapi", "starlette", "pydantic", "pyyaml")


def run(command: list[str], **kwargs: object) -> subprocess.CompletedProcess[str]:
    return subprocess.run(command, capture_output=True, text=True, check=False, **kwargs)  # type: ignore[call-overload]


def one(spec: str, workdir: Path, index: int) -> dict[str, object]:
    env_dir = workdir / f"env{index}"
    venv.EnvBuilder(with_pip=True, clear=True).create(env_dir)
    python = env_dir / ("Scripts/python.exe" if sys.platform == "win32" else "bin/python")
    requirements = spec.split()
    install = run(
        [
            str(python),
            "-m",
            "pip",
            "install",
            "-q",
            "--disable-pip-version-check",
            str(ROOT),
            *TEST_TOOLS,
            *requirements,
        ]
    )
    if install.returncode != 0:
        return {"spec": spec, "installed": False, "error": install.stderr.strip().splitlines()[-1:]}
    freeze = run([str(python), "-m", "pip", "list", "--format=json"])
    packages = {p["name"].lower(): p["version"] for p in json.loads(freeze.stdout)}
    tests = run(
        [str(python), "-m", "pytest", str(ROOT / "tests"), "-q", "--no-header", "-p", "no:cacheprovider"], cwd=ROOT
    )
    summary = next(
        (line for line in reversed(tests.stdout.splitlines()) if re.search(r"\d+ (passed|failed|error)", line)), ""
    )
    return {
        "spec": spec,
        "installed": True,
        "python": run([str(python), "-c", "import platform;print(platform.python_version())"]).stdout.strip(),
        "versions": {name: packages.get(name) for name in TRACKED},
        "exit_code": tests.returncode,
        "summary": summary.strip("= ").strip(),
    }


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("specs", nargs="+")
    parser.add_argument("--workdir", required=True)
    args = parser.parse_args()
    workdir = Path(args.workdir)
    workdir.mkdir(parents=True, exist_ok=True)
    results = []
    for index, spec in enumerate(args.specs):
        outcome = one(spec, workdir, index)
        results.append(outcome)
        print(json.dumps(outcome), flush=True)
    (workdir / "matrix.json").write_text(json.dumps(results, indent=2), encoding="utf-8")
    return 0 if all(r.get("exit_code") == 0 for r in results) else 1


if __name__ == "__main__":
    sys.exit(main())
