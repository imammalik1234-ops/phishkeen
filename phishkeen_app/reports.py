"""Qualitative MIME-only reports; inventory completion never establishes safety."""
from phishkeen_contracts.validation import BUNDLE, digest, identifier, validate_report
from .config import utc


def build(run, result, *, reason="finished"):
    complete = all(c["outcome"] == "completed" for c in result.coverage)
    state = ("completed" if complete else "partial") if reason == "finished" else reason
    if state not in {"completed", "partial", "cancelled", "failed", "interrupted"}:
        state = "failed"
    findings = []
    for part, node in zip(result.parts, result.graph["evidence"][2:]):
        if part.get("defects"):
            findings.append({"schema_version": "1.0.0", "id": identifier("finding"), "investigation_id": run["investigation_id"],
                "run_id": run["id"], "rule_id": "mime.structural_anomaly", "analyzer": run["manifest"]["parser"],
                "ruleset_version": run["manifest"]["ruleset_version"], "category": "indicator", "trust": "analyzer_reported",
                "concern": "informational", "statement": "The MIME parser reported structural anomalies in this part.",
                "evidence_ids": [node["id"]], "explanation": "Inspect this part's recorded defects and original header observations.",
                "limitations": ["A MIME structural defect does not establish phishing or malicious intent."]})
    assessment = {"concern": "undetermined", "completeness": ("complete" if complete else "partial") if reason == "finished" else "not_assessed",
        "rationale": "This run inventories MIME structure only. Phishing, sender authenticity and attachment-content safety remain undetermined.",
        "uncertainties": ["URLs, QR content, attachments and impersonation are not analyzed by this profile.",
                          "Parser observations remain analyzer-reported; hashes establish byte identity only."],
        "method_id": "mime-inventory-only", "method_version": "1.0.0", "contributing_finding_ids": [f["id"] for f in findings],
        "conflicting_evidence_ids": []}
    graph = result.graph
    for obj in graph["objects"]:
        obj["storage_state"] = "available"
        obj["retention"] = ("preserved_original" if obj["representation"] == "raw_eml" else "preserved_derivative") if run.get("preserve_evidence") else (
            "temporary_input" if obj["representation"] == "raw_eml" else "saved_report")
    report = {"schema_version": "1.0.0", "id": identifier("snapshot"), "investigation_id": run["investigation_id"],
        "run_id": run["id"], "created_at": utc(), "run_state": state, "manifest": run["manifest"], "graph": graph,
        "findings": findings, "coverage": result.coverage, "coverage_plan": result.coverage_plan, "assessment": assessment,
        "sections": {"observed_facts": [graph["evidence"][0]["id"]], "analyzer_indicators": [f["id"] for f in findings],
            "derived_hypotheses": [], "analyst_context": [], "conflicting_or_missing_evidence": assessment["uncertainties"],
            "inspection_failures": [] if complete and reason == "finished" else ["Inspection is incomplete; review coverage and limitations."]},
        "safety_notice": BUNDLE["$defs"]["ReportSnapshot"]["properties"]["safety_notice"]["const"], "snapshot_sha256": "0" * 64}
    report["snapshot_sha256"] = digest({k:v for k,v in report.items() if k != "snapshot_sha256"})
    validate_report(report)
    return report
