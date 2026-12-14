"""Read-only comparison with an explicitly selected historical source baseline."""
import argparse
import hashlib
import json
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("baseline", type=Path)
    parser.add_argument("--report", type=Path, help="Save a new comparison without replacing old evidence")
    args = parser.parse_args()
    baseline = json.loads(args.baseline.read_text(encoding="utf-8-sig"))
    files = baseline.get("files", baseline.get("sha256"))
    if not isinstance(files, dict):
        parser.error("Unsupported historical baseline")
    changed = []
    for name, expected in files.items():
        path = ROOT / name.replace("\\", "/")
        if not path.resolve().is_relative_to(ROOT):
            parser.error("Baseline path leaves repository")
        if not path.is_file() or hashlib.sha256(path.read_bytes()).hexdigest() != expected:
            changed.append(name)
    record = {"compared": len(files), "changed_or_missing": changed}
    print(json.dumps(record, indent=2))
    if args.report:
        args.report.parent.mkdir(parents=True, exist_ok=True)
        with args.report.open("x", encoding="utf-8") as stream:
            json.dump(record, stream, indent=2)
            stream.write("\n")
    return int(bool(changed))


if __name__ == "__main__":
    raise SystemExit(main())
