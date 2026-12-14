"""Day 2 check runner; no Docker, production services, or private samples."""
import hashlib
import importlib.metadata
import json
import os
from pathlib import Path
import subprocess
import sys
import time

ROOT = Path(__file__).resolve().parents[1]
OUT = ROOT / "docs/contracts/v1/results"


def git(*args):
    return subprocess.check_output(["git", "--no-optional-locks", "-c", "core.fsmonitor=false", *args], cwd=ROOT, text=True).strip()


def capture():
    OUT.mkdir(parents=True, exist_ok=True)
    target = OUT / "initial-state.json"
    if target.exists():
        raise SystemExit("preserve existing baseline")
    paths = [ROOT / ".gitignore", ROOT / "phishing_ui.py"]
    for directory in ("docs", "reports", "scripts", "tests", "poc"):
        paths += [p for p in (ROOT / directory).rglob("*") if p.is_file()
                  and "__pycache__" not in p.parts
                  and not p.is_relative_to(ROOT / "docs/contracts")
                  and not p.is_relative_to(ROOT / "tests/contracts")]
    hashes = {str(p.relative_to(ROOT)): hashlib.sha256(p.read_bytes()).hexdigest() for p in paths}
    target.write_text(json.dumps({"branch": git("branch", "--show-current"), "status": git("status", "--short"), "sha256": hashes}, indent=2) + "\n")
    print("Preservation baseline:", len(hashes), "files")


def run():
    baseline = json.loads((OUT / "initial-state.json").read_text())
    records = []
    env = os.environ | {"PYTHONDONTWRITEBYTECODE": "1", "PYTHONPATH": str(ROOT)}
    for name, directory in (("contracts", "tests/contracts"), ("existing", "tests")):
        command = [sys.executable, "-B", "-m", "unittest", "discover", "-s", directory, "-v"]
        start = time.monotonic()
        result = subprocess.run(command, cwd=ROOT, env=env, capture_output=True, text=True, timeout=90)
        records.append({"suite": name, "command": command, "returncode": result.returncode,
                        "seconds": time.monotonic()-start, "stdout": result.stdout, "stderr": result.stderr})
        print(result.stderr, flush=True)
    changed = [p for p, digest in baseline["sha256"].items()
               if not (ROOT / p).is_file() or hashlib.sha256((ROOT / p).read_bytes()).hexdigest() != digest]
    versions = {name: importlib.metadata.version(name) for name in ("jsonschema", "referencing", "attrs", "jsonschema-specifications", "rpds-py")}
    report = {"python": sys.version, "dependencies": versions, "suites": records,
              "preservation": {"files": len(baseline["sha256"]), "changed": changed},
              "branch": git("branch", "--show-current"), "status": git("status", "--short")}
    path = OUT / ("checks-" + str(time.time_ns()) + ".json")
    path.write_text(json.dumps(report, indent=2) + "\n")
    print("Evidence:", path)
    return bool(changed or any(record["returncode"] for record in records))


if __name__ == "__main__":
    if sys.argv[1:] == ["--capture"]:
        capture()
    else:
        sys.exit(run())
