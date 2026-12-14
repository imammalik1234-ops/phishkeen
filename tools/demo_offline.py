"""Demonstrate the full offline pipeline using a built-in inert synthetic email."""
import argparse
import io
import json
from pathlib import Path
import sys
import tempfile

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from phishkeen_parser.integration import investigate

SAMPLE = (b"From: sender@example.invalid\r\nSubject: Synthetic MIME demonstration\r\n"
          b"X-Example: first\r\nX-Example: second\r\nMIME-Version: 1.0\r\n"
          b"Content-Type: multipart/mixed; boundary=outer\r\n\r\n"
          b"--outer\r\nContent-Type: multipart/alternative; boundary=inner\r\n\r\n"
          b"--inner\r\nContent-Type: text/plain\r\n\r\nInert test text.\r\n"
          b"--inner\r\nContent-Type: text/html\r\n\r\n<p>Inert HTML; never rendered.</p>\r\n--inner--\r\n"
          b"--outer\r\nContent-Type: application/octet-stream\r\n"
          b"Content-Disposition: attachment; filename=synthetic.bin\r\n\r\nINERT\r\n--outer--\r\n")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--report", type=Path, help="Write a new content-free JSON summary")
    args = parser.parse_args()
    if args.report and args.report.exists():
        parser.error("Report exists")
    with tempfile.TemporaryDirectory(prefix="phishkeen-demo-", dir="/tmp") as parent:
        with investigate(io.BytesIO(SAMPLE), parent=parent, expected_bytes=len(SAMPLE)) as result:
            record = {"synthetic": True, "production_dispatch": False,
                      "outcome": result.coverage[0]["outcome"], "parts": len(result.parts),
                      "objects": len(result.graph["objects"]), "edges": len(result.graph["edges"]),
                      "source_sha256": result.graph["objects"][0]["sha256"],
                      "derived_trust": sorted({e["trust"] for e in result.graph["evidence"][1:]}),
                      "assessment": "No risk assessment or safety conclusion is produced."}
        record["references_revoked"] = result.closed
        record["scratch_children_after_cleanup"] = len(list(Path(parent).iterdir()))
    text = json.dumps(record, indent=2) + "\n"
    print(text, end="")
    if args.report:
        args.report.parent.mkdir(parents=True, exist_ok=True)
        with args.report.open("x", encoding="utf-8") as stream:
            stream.write(text)
    return int(record["outcome"] != "completed" or record["scratch_children_after_cleanup"] != 0)


if __name__ == "__main__":
    raise SystemExit(main())
