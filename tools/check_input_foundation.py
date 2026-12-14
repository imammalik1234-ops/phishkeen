"""Record Day 3 checks without changing the Day 1/2 runners or their evidence."""

import ast
import hashlib
import importlib.metadata
import importlib.util
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import time


ROOT = Path(__file__).resolve().parents[1]
RESULTS = ROOT / "reports/day3-input-foundation"


def sha(path):
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def main():
    baseline = json.loads((RESULTS / "initial-state.json").read_text(encoding="utf-8-sig"))
    environment = dict(os.environ, PYTHONPATH=str(ROOT), PYTHONDONTWRITEBYTECODE="1")
    leftovers_before = set(Path("/tmp").glob("pkday3-tests-*")) | set(
        Path("/tmp").glob("phishkeen-input-*")
    )
    suites = []
    for directory in ("tests/input_foundation", "tests/contracts", "tests"):
        argv = [sys.executable, "-B", "-m", "unittest", "discover", "-s", directory, "-v"]
        start = time.monotonic()
        result = subprocess.run(argv, cwd=ROOT, env=environment, capture_output=True, text=True, timeout=120)
        count = re.search(r"Ran (\d+) tests?", result.stderr)
        suites.append({
            "suite": directory,
            "argv": argv,
            "exit_code": result.returncode,
            "tests": int(count[1]) if count else None,
            "seconds": time.monotonic() - start,
            "stdout": result.stdout,
            "stderr": result.stderr,
        })
    sources = sorted((ROOT / "phishkeen_input").glob("*.py")) + sorted(
        (ROOT / "tests/input_foundation").glob("*.py")
    ) + [Path(__file__).resolve()]
    static_errors = []
    for source in sources:
        text = source.read_text(encoding="utf-8")
        try:
            compile(ast.parse(text, filename=str(source)), str(source), "exec")
        except (SyntaxError, ValueError) as error:
            static_errors.append({"file": str(source.relative_to(ROOT)), "error": type(error).__name__})
        for number, line in enumerate(text.splitlines(), 1):
            if line.rstrip() != line or "\t" in line or len(line) > 120:
                static_errors.append({
                    "file": str(source.relative_to(ROOT)), "line": number, "error": "whitespace_or_width"
                })
    changed = []
    for name, expected in baseline["files"].items():
        path = ROOT / name
        if not path.is_file() or sha(path) != expected:
            changed.append(name)
    leftovers_after = set(Path("/tmp").glob("pkday3-tests-*")) | set(
        Path("/tmp").glob("phishkeen-input-*")
    )
    leftovers = sorted(str(path) for path in leftovers_after - leftovers_before)
    record = {
        "python": sys.version,
        "jsonschema": importlib.metadata.version("jsonschema"),
        "suites": suites,
        "static_checks": {
            "scope": "new Python files: AST/compile, whitespace, tabs, 120-column width", "errors": static_errors
        },
        "optional_tools_available": {
            name: importlib.util.find_spec(name) is not None for name in ("ruff", "black", "bandit")
        },
        "preservation": {"compared": len(baseline["files"]), "changed_or_missing": changed},
        "temporary_directories_left": leftovers,
        "source_sha256": {str(path.relative_to(ROOT)): sha(path) for path in sources},
    }
    destination = RESULTS / ("checks-" + str(time.time_ns()) + ".json")
    destination.write_text(json.dumps(record, indent=2) + "\n", encoding="utf-8")
    print(str(destination.relative_to(ROOT)))
    print(json.dumps({
        "suites": [{k: row[k] for k in ("suite", "tests", "exit_code")} for row in suites],
        "static_errors": static_errors,
        "preservation": record["preservation"],
        "temporary_directories_left": leftovers,
    }, indent=2))
    failed = changed or static_errors or leftovers or any(row["exit_code"] or not row["tests"] for row in suites)
    return int(bool(failed))


if __name__ == "__main__":
    sys.exit(main())
