"""Synthetic persistence integration fixtures; never imports research data."""
import json
from pathlib import Path

from phishkeen_contracts.validation import digest, identifier
from phishkeen_app.config import utc

FIXTURES = Path(__file__).resolve().parents[1] / "contracts/fixtures"


def fixture(name):
    return json.loads((FIXTURES / (name + ".json")).read_text())


def prepare(store, *, preserve=False):
    inv = store.create({"schema_version": "1.0.0", "input_kind": "eml", "preserve_evidence": preserve,
                        "profile_id": "synthetic-contract-only"},
                       fixture("manifest"), identifier("epoch"))
    run = inv["current_run_id"]
    store.update(run, "input_started")
    store.update(run, "input_finalized")
    store.update(run, "dispatch", worker_generation=identifier("generation"), started_at=utc())
    store.update(run, "worker_terminal")
    text = json.dumps(fixture("report")).replace("inv_00000000-0000-4000-8000-000000000001", inv["id"])
    text = text.replace("run_00000000-0000-4000-8000-000000000001", run)
    report = json.loads(text)
    report["created_at"] = utc()
    material = fixture("object-bytes-hex")
    for obj in report["graph"]["objects"]:
        if preserve:
            obj["retention"]="preserved_original" if obj["representation"]=="raw_eml" else "preserved_derivative"
        elif obj["retention"] != "temporary_input":
            obj["retention"] = "saved_report"
        store.put(obj["id"], [bytes.fromhex(material[obj["id"]])])
    report["snapshot_sha256"] = digest({k:v for k,v in report.items() if k != "snapshot_sha256"})
    return inv, report
