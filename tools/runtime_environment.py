"""Inspect the qualified rootless runtime without exposing credential material."""
import importlib.metadata
import json
import subprocess


def run(*args):
    result = subprocess.run(args, capture_output=True, text=True, timeout=30)
    return {"exit_code": result.returncode, "stdout": result.stdout.strip(), "stderr": result.stderr.strip()}


record = {"daemon": run("systemctl", "--user", "is-active", "docker"),
          "docker": run("docker", "--context", "rootless", "info", "--format", "{{json .SecurityOptions}}"),
          "images": run("docker", "--context", "rootless", "image", "ls", "--format", "{{.Repository}} {{.Tag}} {{.ID}}"),
          "packages": {}}
for name in ("fastapi", "uvicorn", "httpx", "cryptography", "playwright"):
    try:
        record["packages"][name] = importlib.metadata.version(name)
    except importlib.metadata.PackageNotFoundError:
        record["packages"][name] = None
print(json.dumps(record, indent=2))
