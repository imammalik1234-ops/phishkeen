"""Generate only the separately versioned MIME descriptor schema."""
import json
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from phishkeen_parser.schema import SCHEMA

target = ROOT / "docs/contracts/descriptors/v1/descriptors.schema.json"
target.parent.mkdir(parents=True, exist_ok=True)
target.write_text(json.dumps(SCHEMA, indent=2) + "\n", encoding="utf-8")
print(target.relative_to(ROOT))
