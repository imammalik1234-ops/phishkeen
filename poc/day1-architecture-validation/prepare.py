"""Record existing work and derive a restrictive profile from upstream Moby."""
import hashlib
import json
import os
from pathlib import Path
import subprocess
import urllib.request

ROOT = Path(__file__).resolve().parent
REPO = ROOT.parent.parent


def git(*args):
    return subprocess.check_output(["git", "--no-optional-locks", "-c", "core.fsmonitor=false",
                                    "-C", str(REPO), *args], text=True).strip()


def snapshot():
    paths = [REPO / name for name in (".gitignore", "phishing_ui.py")]
    for name in ("docs", "reports", "scripts", "tests"):
        paths.extend(p for p in (REPO / name).rglob("*") if p.is_file()
                     and "__pycache__" not in p.parts)
    return {str(p.relative_to(REPO)): hashlib.sha256(p.read_bytes()).hexdigest() for p in paths}


if __name__ == "__main__":
    results = ROOT / "results"
    results.mkdir(exist_ok=True)
    baseline = results / "repository-baseline.json"
    if baseline.exists():
        raise SystemExit("baseline already exists; preserve it")
    baseline.write_text(json.dumps({"branch": git("branch", "--show-current"),
        "status": git("status", "--short"), "diff": git("diff", "--", ".gitignore", "phishing_ui.py"),
        "sha256": snapshot()}, indent=2) + "\n")
    target = ROOT / "seccomp"
    target.mkdir(exist_ok=True)
    source = "https://raw.githubusercontent.com/moby/profiles/main/seccomp/default.json"
    raw = urllib.request.urlopen(source, timeout=30).read()
    profile = json.loads(raw)
    (target / "upstream-default.json").write_bytes(raw)
    (target / "UPSTREAM-LICENSE").write_bytes(urllib.request.urlopen(
        "https://raw.githubusercontent.com/moby/profiles/main/LICENSE", timeout=30).read())
    # Drop alternate architectures: this POC qualifies x86-64 only.
    profile.pop("archMap", None)
    profile["architectures"] = ["SCMP_ARCH_X86_64"]
    forbidden = {"socket", "socketpair", "socketcall", "io_uring_setup", "io_uring_enter",
                 "io_uring_register", "recvmsg", "recvmmsg", "recvmmsg_time64", "pidfd_getfd"}
    for rule in profile["syscalls"]:
        rule["names"] = [name for name in rule["names"] if name not in forbidden]
    profile["syscalls"] = [rule for rule in profile["syscalls"] if rule["names"]]
    profile["syscalls"].append({"names": ["socket", "socketpair"], "action": "SCMP_ACT_ALLOW",
        "args": [{"index": 0, "value": 1, "op": "SCMP_CMP_EQ"}]})
    (target / "no-ip.json").write_text(json.dumps(profile, indent=2) + "\n")
    (target / "source.json").write_text(json.dumps({"url": source,
        "upstream_sha256": hashlib.sha256(raw).hexdigest(),
        "candidate_sha256": hashlib.sha256((target / "no-ip.json").read_bytes()).hexdigest(),
        "note": "Vendored snapshot; not an assertion of equivalence to Engine builtin profile."}, indent=2) + "\n")
    print("Baseline recorded; upstream and derived profile saved")
