"""Run every synthetic regression suite; historical baselines are not regression gates."""
import argparse
import ast
import hashlib
import importlib.metadata
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import time

ROOT = Path(__file__).resolve().parents[1]


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--report", type=Path, help="Write a new JSON result; existing files are never replaced")
    parser.add_argument("--lock", type=Path, default=ROOT / "requirements-app.lock", help="Exact installed dependency lock")
    args = parser.parse_args()
    if args.report and args.report.exists():
        parser.error("Report exists; choose a new destination")
    directories = sorted({path.parent for base in (ROOT / "tests", ROOT / "poc")
                          for path in base.rglob("test_*.py") if "__pycache__" not in path.parts})
    environment = dict(os.environ, PYTHONPATH=str(ROOT), PYTHONDONTWRITEBYTECODE="1")
    sources = set(ROOT.glob("*.py"))
    for name in ("phishkeen_contracts", "phishkeen_input", "phishkeen_parser", "phishkeen_analysis", "phishkeen_app", "phishkeen_runtime", "scripts", "tools", "tests", "poc"):
        sources.update(path for path in (ROOT / name).rglob("*.py") if "__pycache__" not in path.parts)
    static_errors = []
    for source in sorted(sources):
        try:
            compile(ast.parse(source.read_text(encoding="utf-8-sig"), filename=str(source)), str(source), "exec")
        except (SyntaxError, ValueError) as error:
            static_errors.append({"file": str(source.relative_to(ROOT)), "error": type(error).__name__})
    locked = {}
    for line in args.lock.read_text(encoding="utf-8").splitlines():
        if line.strip() and not line.startswith("#"):
            name, version = line.split("==")
            locked[name] = version
    installed = {name: importlib.metadata.version(name) for name in locked}
    dependency_mismatches = [name for name in locked if locked[name] != installed[name]]
    suites = []
    for directory in directories:
        command = [sys.executable, "-B", "-m", "unittest", "discover", "-s", str(directory), "-v"]
        start = time.monotonic()
        try:
            result = subprocess.run(command, cwd=ROOT, env=environment, capture_output=True, text=True, timeout=180)
        except subprocess.TimeoutExpired:
            result = subprocess.CompletedProcess(command, 124, "", "SUITE_TIMEOUT: exceeded 180 seconds")
        count = re.search(r"Ran (\d+) tests?", result.stderr)
        row = {"suite": str(directory.relative_to(ROOT)), "tests": int(count[1]) if count else 0,
               "exit_code": result.returncode, "seconds": round(time.monotonic() - start, 3),
               "stdout": result.stdout, "stderr": result.stderr}
        suites.append(row)
        print(f"{row['suite']}: {row['tests']} tests, exit {row['exit_code']}", flush=True)
        if row["exit_code"] or not row["tests"]:
            print(result.stdout + result.stderr, flush=True)
    record = {"python": sys.version, "jsonschema": importlib.metadata.version("jsonschema"),
              "suites": suites, "total_tests": sum(row["tests"] for row in suites),
              "dependencies": installed, "dependency_mismatches": dependency_mismatches,
              "static_errors": static_errors,
              "source_sha256": {str(p.relative_to(ROOT)): hashlib.sha256(p.read_bytes()).hexdigest()
                                for p in sorted(sources)},
              "historical_preservation": "separate: see tools/check_preservation.py"}
    if args.report:
        args.report.parent.mkdir(parents=True, exist_ok=True)
        with args.report.open("x", encoding="utf-8") as stream:
            json.dump(record, stream, indent=2)
            stream.write("\n")
    failed = bool(static_errors or dependency_mismatches or not suites
                  or any(row["exit_code"] or not row["tests"] for row in suites))
    print(f"Total: {record['total_tests']} tests; static errors: {len(static_errors)}; "
          f"dependency mismatches: {len(dependency_mismatches)}; {'FAIL' if failed else 'PASS'}", flush=True)
    return int(failed)


if __name__ == "__main__":
    sys.exit(main())
