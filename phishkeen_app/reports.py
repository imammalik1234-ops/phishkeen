"""Qualitative static reports; completed inspection never establishes safety."""
from phishkeen_contracts.validation import BUNDLE, digest, identifier, validate_report
from .config import utc


def build(run, result, *, reason="finished"):
    # Failed/cancelled child execution must account for every planned analyzer.
    root_id = result.graph["evidence"][0]["id"]
    present = {c["analyzer"]["id"] for c in result.coverage}
    for analyzer in run["manifest"]["analyzers"]:
        if analyzer["id"] not in present:
            result.coverage_plan.append({"target_id": root_id, "analyzer": analyzer})
            result.coverage.append({"target_id": root_id, "analyzer": analyzer, "outcome": "skipped",
                "reason_code": "static_analysis_not_run", "limits": [], "source": "application", "diagnostic_id": None})
    complete = all(c["outcome"] == "completed" for c in result.coverage)
    state = ("completed" if complete else "partial") if reason == "finished" else reason
    if state not in {"completed", "partial", "cancelled", "failed", "interrupted"}:
        state = "failed"
    findings = list(getattr(result, "findings", []))
    for part, node in zip(result.parts, result.graph["evidence"][2:]):
        if part.get("defects"):
            findings.append({"schema_version": "1.0.0", "id": identifier("finding"), "investigation_id": run["investigation_id"],
                "run_id": run["id"], "rule_id": "mime.structural_anomaly", "analyzer": run["manifest"]["parser"],
                "ruleset_version": run["manifest"]["ruleset_version"], "category": "indicator", "trust": "analyzer_reported",
                "concern": "informational", "statement": "The MIME parser reported structural anomalies in this part.",
                "evidence_ids": [node["id"]], "explanation": "Inspect this part's recorded defects and original header observations.",
                "limitations": ["A MIME structural defect does not establish phishing or malicious intent."]})
    advanced = bool(getattr(result, "findings", [])) or any(c["analyzer"]["id"].startswith("static_") and c["source"] == "analyzer_reported" for c in result.coverage)
    # Ordinal rule concerns are not added, counted as votes or treated as probabilities.
    # A positive observation survives unrelated gaps; absence is reported only for
    # completed selected inspections. Interrupted executions remain undetermined.
    concerns = {f["concern"] for f in findings if f["analyzer"]["id"].startswith("static_")}
    concern = next((c for c in ("high", "elevated", "low") if c in concerns),
                   "none_detected" if complete and advanced else "undetermined")
    if reason != "finished":
        concern = "undetermined"
    rationale = ("The cited static rules report " + concern + " concern within the selected offline inspections. "
                 "Related observations are not added into a score. Sender authenticity, malicious intent and safety remain undetermined.")
    if concern == "none_detected":
        rationale = "No concern-bearing rule matched within the completed selected inspections. This does not establish that the email is benign or safe."
    assessment = {"concern": concern, "completeness": ("complete" if complete else "partial") if reason == "finished" else "not_assessed",
        "rationale": (rationale
                      if advanced else "Static threat analysis was not completed. Review individual inspection coverage."),
        "uncertainties": ["No URL navigation, reputation lookup, sender-authentication validation or attachment execution was performed.",
                          "Only bounded declared text, PNG/JPEG QR images, sender headers and selected attachment bytes were inspected.",
                          "Archive members, PDF semantics/streams and unsupported formats remain uninspected.",
                          "Analyzer-reported observations and synthetic regression do not establish real-world detection accuracy."]
                         + [c["analyzer"]["id"] + ": " + c["reason_code"] for c in result.coverage if c["outcome"] != "completed"],
        "method_id": "static-rule-concern" if advanced else "inspection-unavailable", "method_version": "1.0.0", "contributing_finding_ids": [f["id"] for f in findings],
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
