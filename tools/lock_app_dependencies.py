"""Freeze the resolved Linux application environment, excluding browser-only tools."""
import importlib.metadata
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
packages = {p.metadata["Name"].lower().replace("_", "-"): p.version for p in importlib.metadata.distributions()
            if p.metadata["Name"].lower() not in {"pip", "setuptools", "wheel", "playwright", "greenlet"}}
(ROOT / "requirements-app.lock").write_text("# Resolved on Linux; all direct and transitive application dependencies.\n"
    + "\n".join(f"{name}=={packages[name]}" for name in sorted(packages)) + "\n")
(ROOT / "requirements-browser.lock").write_text("-r requirements-app.lock\n"
    + "\n".join(f"{name}=={importlib.metadata.version(name)}" for name in ("playwright", "greenlet")) + "\n")
print(f"Locked {len(packages)} application packages and 2 browser-test packages")
