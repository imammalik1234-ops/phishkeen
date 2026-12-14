"""Inspect staged blobs before a checkpoint; never print matched secret values."""
import argparse
import json
from pathlib import Path
import re
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[1]
FORBIDDEN_SUFFIXES = {".pkl", ".joblib", ".mbox", ".eml", ".sqlite", ".sqlite3", ".db", ".key", ".pem",
                      ".p12", ".pfx", ".zip", ".log", ".sock"}
SECRET_PATTERNS = {
    "private_key": re.compile(rb"-----BEGIN (?:RSA |EC |OPENSSH |ENCRYPTED )?PRIVATE KEY-----"),
    "github_token": re.compile(rb"(?:gh[pousr]_[A-Za-z0-9]{30,}|github_pat_[A-Za-z0-9_]{30,})"),
    "aws_access_key": re.compile(rb"(?:AKIA|ASIA)[A-Z0-9]{16}"),
    "openai_key": re.compile(rb"sk-(?:proj-|svcacct-)?[A-Za-z0-9_-]{40,}"),
    "credential_url": re.compile(rb"https?://[^\s/:@]+:[^\s/@]+@"),
}


def git(*args):
    return subprocess.check_output(["git", "--no-optional-locks", *args], cwd=ROOT)


def inspect(paths, *, staged):
    problems = []
    total = 0
    for name in paths:
        path = Path(name)
        if (path.suffix.lower() in FORBIDDEN_SUFFIXES or name.startswith(("data/", ".aws/", ".codex/", ".venv/"))
                or path.name.startswith(".env") and path.name != ".env.example"
                or path.name == "secrets.toml"):
            problems.append({"file": name, "reason": "private_or_runtime_artifact"})
            continue
        raw = git("show", ":" + name) if staged else (ROOT / name).read_bytes()
        total += len(raw)
        try:
            raw.decode("utf-8-sig")
        except UnicodeDecodeError:
            problems.append({"file": name, "reason": "non_text_blob_requires_review"})
            continue
        for label, pattern in SECRET_PATTERNS.items():
            if pattern.search(raw):
                problems.append({"file": name, "reason": label})
    return {"files_inspected": len(paths), "bytes_inspected": total, "problems": problems}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--inventory", action="store_true", help="Inspect tracked/untracked nonignored files instead")
    args = parser.parse_args()
    command = ("ls-files", "--cached", "--others", "--exclude-standard", "-z") if args.inventory else (
        "diff", "--cached", "--name-only", "--diff-filter=ACMR", "-z")
    paths = sorted(set(name.decode("utf-8") for name in git(*command).split(b"\0") if name))
    result = inspect(paths, staged=not args.inventory)
    print(json.dumps(result, indent=2))
    return int(bool(result["problems"]))


if __name__ == "__main__":
    sys.exit(main())
