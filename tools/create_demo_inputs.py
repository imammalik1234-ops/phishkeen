"""Write three harmless manual-acceptance inputs only under ignored .runtime."""
import hashlib
import json
from pathlib import Path

from analysis_fixtures import cases


def main():
    directory = Path(__file__).resolve().parents[1] / ".runtime/demo-inputs"
    directory.mkdir(parents=True, exist_ok=True)
    result = []
    for name, value in cases().items():
        if name not in {"benign", "suspicious", "qr"}:
            continue
        raw, state, concern, _ = value
        path = directory / (name + ".eml")
        if path.exists():
            if path.is_symlink() or path.read_bytes() != raw:
                raise ValueError("EXISTING_DEMO_DIFFERS")
        else:
            with path.open("xb") as stream:
                stream.write(raw)
        result.append({"file": str(path), "sha256": hashlib.sha256(raw).hexdigest(), "state": state, "concern": concern})
    print(json.dumps({"synthetic_only": True, "inputs": result}, indent=2))


if __name__ == "__main__":
    main()
