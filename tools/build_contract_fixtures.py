"""Generate only synthetic contract examples, never parse email or image data."""
import hashlib
import json
from pathlib import Path
import sys
ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from phishkeen_contracts.validation import canonical, digest

OUT = ROOT / "tests/contracts/fixtures"


def id_(prefix, number=1): return f"{prefix}_00000000-0000-4000-8000-{number:012x}"
def write(name, value): (OUT / name).write_text(json.dumps(value, indent=2) + "\n")


if __name__ == "__main__":
    OUT.mkdir(parents=True, exist_ok=True)
    stamp = "2026-11-29T00:00:00Z"
    analyzer = {"id": "fixture.static", "version": "1.0.0"}
    config = {"profile": "synthetic-contract-only", "fixture": True}
    manifest = {"schema_version": "1.0.0", "application_version": "0.0.0-fixture", "api_version": "1.0.0",
        "worker_protocol_version": "1.0.0", "worker_image_digest": "sha256:" + "0"*64, "parser": analyzer,
        "analyzers": [analyzer], "ruleset_version": "1.0.0", "configuration_sha256": digest(config),
        "profile_id": "synthetic-contract-only", "profile_version": "1.0.0", "mime_features": [], "image_codecs": [],
        "qualified_profiles": ["synthetic-contract-only"], "capabilities": [{"id": "fixture-contract-check",
            "operation": "inspect", "status": "qualified", "reason": "synthetic_only", "analyzer": analyzer,
            "qualification_id": "fixture-tests-not-runtime-qualification"}],
        "resource_limits": {"raw_input_bytes": 26214400, "derived_bytes": 104857600, "object_count": 256,
            "mime_depth": 20, "mime_parts": 1024, "image_pixels": 25000000, "analysis_ms": 120000,
            "memory_bytes": 268435456, "pids": 32, "cpu_millicores": 500, "disk_io_throttling": "unavailable"}}
    write("configuration.json", config); write("manifest.json", manifest)
    kinds = ["raw_eml", "parsed_message", "mime_part", "decoded_bytes", "decoded_text", "extracted_url", "normalized_domain", "raster_image", "qr_payload", "extracted_url"]
    parents = [None, 0, 1, 2, 3, 4, 5, 3, 7, 8]
    transforms = [None, "parse_message", "select_mime_part", "decode_transfer", "decode_charset", "extract_url", "normalize_domain", "identify_image", "decode_qr", "extract_url"]
    objects, nodes, edges, byte_hex = [], [], [], {}
    for index, kind in enumerate(kinds):
        raw = ("synthetic " + kind + " " + str(index)).encode()
        if kind == "extracted_url": raw = b"https://example.test/login"
        if kind == "normalized_domain": raw = b"example.test"
        key = id_("obj", index+1)
        byte_hex[key] = raw.hex()
        sha = hashlib.sha256(raw).hexdigest()
        objects.append({"schema_version": "1.0.0", "id": key, "investigation_id": id_("inv"), "run_id": id_("run"),
            "byte_length": len(raw), "sha256": sha, "representation": kind,
            "character_length": len(raw.decode()) if kind in {"decoded_text", "qr_payload", "extracted_url", "normalized_domain"} else None,
            "retention": "temporary_input" if index == 0 else "temporary_result", "storage_state": "available"})
        parent = parents[index]
        locator = {"type": "message"} if parent is None else {"type": "mime_part", "path": [0]}
        nodes.append({"schema_version": "1.0.0", "id": id_("ev", index+1), "investigation_id": id_("inv"), "run_id": id_("run"),
            "kind": kind, "representation": kind, "object_id": key, "sha256": sha,
            "trust": "application_verified_bytes" if index == 0 else "analyzer_reported",
            "parent_ids": [] if parent is None else [id_("ev", parent+1)], "locator": locator,
            "analyzer": None if parent is None else analyzer, "limitations": [] if parent is None else ["Synthetic claim; not independent semantic verification."]})
        if parent is not None:
            edges.append({"parent_id": id_("ev", parent+1), "child_id": id_("ev", index+1),
                "transformation": {"name": transforms[index], "version": "1.0.0", "analyzer": analyzer,
                    "source_locator": {"type": "message"}, "limitations": ["Synthetic representation only."]}, "child_sha256": sha})
    graph = {"schema_version": "1.0.0", "investigation_id": id_("inv"), "run_id": id_("run"), "objects": objects, "evidence": nodes, "edges": edges}
    write("graph.json", graph); write("object-bytes-hex.json", byte_hex)
    finding = {"schema_version": "1.0.0", "id": id_("find"), "investigation_id": id_("inv"), "run_id": id_("run"),
        "rule_id": "fixture.url", "ruleset_version": "1.0.0", "analyzer": analyzer, "category": "indicator",
        "trust": "analyzer_reported", "concern": "elevated", "statement": "Synthetic analyzer reports a URL.",
        "evidence_ids": [id_("ev", 6)], "explanation": "Fixture illustrates an evidence-linked finding.",
        "limitations": ["Not evidence of malicious intent or successful exploitation."]}
    coverage = [{"target_id": node["id"], "analyzer": analyzer, "outcome": "completed", "reason_code": "fixture_only",
                 "limits": [], "diagnostic_id": None, "source": "analyzer_reported"} for node in nodes]
    plan = [{"target_id": node["id"], "analyzer": analyzer} for node in nodes]
    report = {"schema_version": "1.0.0", "id": id_("snap"), "investigation_id": id_("inv"), "run_id": id_("run"),
        "created_at": stamp, "run_state": "completed", "manifest": manifest, "graph": graph, "findings": [finding],
        "coverage": coverage, "coverage_plan": plan, "assessment": {"concern": "elevated", "completeness": "complete",
            "rationale": "Synthetic concern only.", "uncertainties": ["No security interpretation has been independently established."],
            "method_id":"qualitative-static", "method_version":"1.0.0", "contributing_finding_ids":[id_("find")], "conflicting_evidence_ids":[]},
        "sections": {"observed_facts": [id_("ev")], "analyzer_indicators": [id_("find")], "derived_hypotheses": [],
            "analyst_context": [], "conflicting_or_missing_evidence": [], "inspection_failures": []},
        "safety_notice": "Absence of indicators does not establish safety."}
    report["snapshot_sha256"] = digest(report)
    write("report.json", report)
    section_names = [("facts","observed_facts"),("indicators","analyzer_indicators"),("hypotheses","derived_hypotheses"),
        ("analyst_context","analyst_context"),("conflicts",None),("inspection_failures",None),("coverage",None),("assessment",None)]
    human = {"schema_version":"1.0.0","snapshot_id":report["id"],"snapshot_sha256":report["snapshot_sha256"],
        "text_mode":"plain_untrusted", "sections":[{"id":name,"paragraphs":["Synthetic display text; escape at rendering."],
        "evidence_ids": report["sections"][key] if name in {"facts","analyst_context"} else [],
        "finding_ids": report["sections"][key] if name in {"indicators","hypotheses"} else []} for name,key in section_names]}
    write("human-report.json", human)
    run = {"schema_version": "1.0.0", "id": id_("run"), "investigation_id": id_("inv"), "state": "awaiting_input",
        "created_at": stamp, "started_at": None, "ended_at": None, "application_epoch": id_("epoch"),
        "worker_generation": None, "manifest": manifest, "assessment_id": None, "coverage": [], "coverage_plan": [], "failure": None}
    write("run.json", run)
    investigation = {"schema_version": "1.0.0", "id": id_("inv"), "input_kind": "eml", "created_at": stamp,
        "preserve_evidence": False, "status": "awaiting_input", "run_ids": [id_("run")], "current_run_id": id_("run")}
    write("investigation.json", investigation)
    for state, outcome in (("partial", "unsupported"), ("interrupted", "skipped")):
        changed = json.loads(json.dumps(report))
        changed["run_state"] = state
        changed["coverage"][0]["outcome"] = outcome
        changed["coverage"][0]["reason_code"] = "fixture_interruption"
        changed["assessment"]["completeness"] = "partial"
        if state == "interrupted": changed["assessment"]["concern"] = "undetermined"
        changed["snapshot_sha256"] = digest({key:value for key,value in changed.items() if key != "snapshot_sha256"})
        write(state + "-report.json", changed)
    print("Synthetic fixtures generated")
