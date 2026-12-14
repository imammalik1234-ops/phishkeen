"""Maintainable source for the checked-in Draft 2020-12 contract bundle."""
import json
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1] / "docs/contracts/v1"
D = {}


def text(limit=4096, pattern=None):
    value = {"type": "string", "minLength": 1, "maxLength": limit}
    if pattern: value["pattern"] = pattern
    return value


def enum(*values): return {"enum": list(values)}
def ref(name): return {"$ref": "#/$defs/" + name}
def nullable(value): return {"anyOf": [value, {"type": "null"}]}
def array(item, maximum=256, minimum=0): return {"type": "array", "items": item, "minItems": minimum, "maxItems": maximum, "uniqueItems": True}
def integer(maximum=2**53-1, minimum=0): return {"type": "integer", "minimum": minimum, "maximum": maximum}
def obj(properties, optional=()): return {"type": "object", "properties": properties, "required": [k for k in properties if k not in optional], "additionalProperties": False}
def versioned(properties, optional=()): return obj({"schema_version": {"const": "1.0.0"}, **properties}, optional)


for name, prefix in {"InvestigationId": "inv", "RunId": "run", "EvidenceId": "ev", "ObjectId": "obj", "FindingId": "find", "SnapshotId": "snap", "EpochId": "epoch", "GenerationId": "gen", "LeaseId": "lease", "DiagnosticId": "diag", "MessageId": "msg", "StreamId": "stream", "ObjectHandle": "handle", "DeletionId": "del"}.items():
    D[name] = text(48, rf"^{prefix}_[0-9a-f]{{8}}-[0-9a-f]{{4}}-4[0-9a-f]{{3}}-[89ab][0-9a-f]{{3}}-[0-9a-f]{{12}}$")
D["Timestamp"] = text(32, r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{1,6})?Z$") | {"format": "date-time"}
D["Digest"] = text(64, "^[0-9a-f]{64}$")
D["Version"] = text(64, r"^[0-9]+\.[0-9]+\.[0-9]+(?:-[a-z0-9.-]+)?$")
D["Name"] = text(96, r"^[a-z][a-z0-9_.-]*$")
D["Candidate"] = text(64, r"^[a-zA-Z0-9_-]+$")
states = ["awaiting_input", "receiving", "queued", "running", "finalizing", "completed", "partial", "failed", "cancelling", "cancelled", "interrupted"]
D["Lifecycle"] = enum(*states)
D["Outcome"] = enum("completed", "partial", "unsupported", "encrypted", "failed", "skipped", "limit_exceeded")
D["Representation"] = enum("raw_eml", "parsed_message", "mime_part", "decoded_bytes", "decoded_text", "extracted_url", "raster_image", "qr_payload", "normalized_domain")
D["Trust"] = enum("application_verified_bytes", "analyzer_reported", "derived_inference", "analyst_confirmed")
D["Analyzer"] = obj({"id": ref("Name"), "version": ref("Version")})
D["Limit"] = obj({"name": ref("Name"), "maximum": integer(), "observed": nullable(integer()), "unit": enum("bytes", "items", "depth", "milliseconds", "pixels")})
D["Failure"] = obj({"code": ref("Name"), "diagnostic_id": ref("DiagnosticId"), "retryable": {"type": "boolean"}})
D["Empty"] = obj({})
error_codes = {"INVALID_REQUEST": 400, "INVALID_IDENTIFIER": 400, "UNAUTHORIZED": 401, "CSRF_FAILED": 403,
    "FORBIDDEN": 403, "NOT_FOUND": 404, "EVIDENCE_MISSING": 404, "STATE_CONFLICT": 409,
    "QUEUE_BUSY": 409, "CANCEL_CONFLICT": 409, "RETENTION_EXPIRED": 410, "INPUT_UNAVAILABLE": 410,
    "UPLOAD_TOO_LARGE": 413, "UNSUPPORTED_INPUT": 415, "UPLOAD_INCOMPLETE": 400,
    "UPLOAD_TIMEOUT": 408, "UPLOAD_QUOTA": 507, "INTERRUPTED": 409, "VERSION_INCOMPATIBLE": 409,
    "WORKER_UNAVAILABLE": 503, "INTERNAL_ERROR": 500}
D["Error"] = versioned({"error": obj({"code": enum(*error_codes), "message": text(240),
    "retryable": {"type": "boolean"}, "diagnostic_id": ref("DiagnosticId")})})
representation = ref("Representation")
D["ObjectManifest"] = versioned({"id": ref("ObjectId"), "investigation_id": ref("InvestigationId"),
    "run_id": ref("RunId"), "byte_length": integer(104857600), "sha256": ref("Digest"),
    "representation": representation, "character_length": nullable(integer(104857600)),
    "retention": enum("temporary_input", "temporary_result", "preserved_original", "preserved_derivative", "saved_report"),
    "storage_state": enum("staging", "finalized_unreferenced", "available", "pending_delete", "deleted", "expired", "missing", "corrupt")})
locator_variants = {
    "message": {},
    "header": {"name": text(128, "^[A-Za-z0-9-]+$"), "occurrence": integer(1023)},
    "mime_part": {"path": array(integer(1023), 20)},
    "original_bytes": {"representation_id": ref("ObjectId"), "start": integer(104857600), "end": integer(104857600)},
    "derived_text": {"representation_id": ref("ObjectId"), "decoder_version": ref("Version"), "start": integer(104857600), "end": integer(104857600)},
    "embedded_object": {"representation_id": ref("ObjectId"), "relationship": enum("content_id", "attachment", "inline", "extracted"), "member_index": integer(1023)},
}
# MIME path indices may repeat; uniqueness is not meaningful for a path.
locator_variants["mime_part"]["path"].pop("uniqueItems")
D["Locator"] = {"oneOf": [obj({"type": {"const": name}, **props}) for name, props in locator_variants.items()]}
D["Evidence"] = versioned({"id": ref("EvidenceId"), "investigation_id": ref("InvestigationId"), "run_id": ref("RunId"),
    "kind": representation, "representation": representation, "object_id": ref("ObjectId"),
    "sha256": ref("Digest"), "trust": ref("Trust"), "parent_ids": array(ref("EvidenceId"), 8),
    "locator": ref("Locator"), "analyzer": nullable(ref("Analyzer")), "limitations": array(text(1024), 32)})
transforms = {"parse_message": [["raw_eml", "parsed_message"]], "select_mime_part": [["parsed_message", "mime_part"], ["mime_part", "mime_part"]],
    "decode_transfer": [["mime_part", "decoded_bytes"]], "decode_charset": [["decoded_bytes", "decoded_text"]],
    "extract_url": [["decoded_text", "extracted_url"], ["qr_payload", "extracted_url"]],
    "identify_image": [["decoded_bytes", "raster_image"]], "decode_qr": [["raster_image", "qr_payload"]],
    "normalize_domain": [["extracted_url", "normalized_domain"]]}
D["Transformation"] = obj({"name": enum(*transforms), "version": {"const": "1.0.0"}, "analyzer": ref("Analyzer"),
    "source_locator": ref("Locator"), "limitations": array(text(1024), 32)})
D["EvidenceEdge"] = obj({"parent_id": ref("EvidenceId"), "child_id": ref("EvidenceId"),
    "transformation": ref("Transformation"), "child_sha256": ref("Digest")})
D["EvidenceGraph"] = versioned({"investigation_id": ref("InvestigationId"), "run_id": ref("RunId"),
    "objects": array(ref("ObjectManifest")), "evidence": array(ref("Evidence")), "edges": array(ref("EvidenceEdge"), 512)})
D["Finding"] = versioned({"id": ref("FindingId"), "investigation_id": ref("InvestigationId"), "run_id": ref("RunId"),
    "rule_id": ref("Name"), "ruleset_version": ref("Version"), "analyzer": ref("Analyzer"),
    "category": enum("indicator", "hypothesis"), "trust": enum("analyzer_reported", "derived_inference"),
    "concern": enum("informational", "low", "elevated", "high"), "statement": text(2048),
    "evidence_ids": array(ref("EvidenceId"), 32, 1), "explanation": text(), "limitations": array(text(1024), 32, 1)})
D["Coverage"] = obj({"target_id": ref("EvidenceId"), "analyzer": ref("Analyzer"), "outcome": ref("Outcome"),
    "reason_code": ref("Name"), "limits": array(ref("Limit"), 32), "diagnostic_id": nullable(ref("DiagnosticId")),
    "source": enum("application", "analyzer_reported")})
D["CoverageTarget"] = obj({"target_id": ref("EvidenceId"), "analyzer": ref("Analyzer")})
D["ResourceLimits"] = obj({"raw_input_bytes": integer(104857600, 1), "derived_bytes": integer(1073741824, 1),
    "object_count": integer(1024, 1), "mime_depth": integer(100, 1), "mime_parts": integer(10000, 1),
    "image_pixels": integer(100000000, 1), "analysis_ms": integer(3600000, 1), "memory_bytes": integer(8589934592, 1),
    "pids": integer(256, 1), "cpu_millicores": integer(8000, 1), "disk_io_throttling": enum("unavailable", "enforced", "not_qualified")})
D["Capability"] = obj({"id": ref("Name"), "operation": enum("identify", "extract", "inspect"),
    "status": enum("qualified", "unsupported", "disabled", "not_qualified"), "reason": ref("Name"),
    "analyzer": nullable(ref("Analyzer")), "qualification_id": nullable(ref("Name"))})
D["VersionManifest"] = versioned({"application_version": ref("Version"), "api_version": {"const": "1.0.0"},
    "worker_protocol_version": {"const": "1.0.0"}, "worker_image_digest": text(71, "^sha256:[0-9a-f]{64}$"),
    "parser": ref("Analyzer"), "analyzers": array(ref("Analyzer"), 64), "ruleset_version": ref("Version"),
    "configuration_sha256": ref("Digest"), "profile_id": ref("Name"), "profile_version": ref("Version"),
    "mime_features": array(ref("Name"), 64), "image_codecs": array(ref("Name"), 32),
    "qualified_profiles": array(ref("Name"), 32), "capabilities": array(ref("Capability"), 128),
    "resource_limits": ref("ResourceLimits")})
D["Investigation"] = versioned({"id": ref("InvestigationId"), "input_kind": enum("eml", "pasted_text"),
    "created_at": ref("Timestamp"), "preserve_evidence": {"type": "boolean"}, "status": ref("Lifecycle"),
    "run_ids": array(ref("RunId"), 128, 1), "current_run_id": ref("RunId")})
D["Run"] = versioned({"id": ref("RunId"), "investigation_id": ref("InvestigationId"), "state": ref("Lifecycle"),
    "created_at": ref("Timestamp"), "started_at": nullable(ref("Timestamp")), "ended_at": nullable(ref("Timestamp")),
    "application_epoch": ref("EpochId"), "worker_generation": nullable(ref("GenerationId")),
    "manifest": ref("VersionManifest"), "assessment_id": nullable(ref("SnapshotId")),
    "coverage": array(ref("Coverage")), "coverage_plan": array(ref("CoverageTarget")), "failure": nullable(ref("Failure"))})
D["Assessment"] = obj({"concern": enum("none_detected", "low", "elevated", "high", "undetermined"),
    "completeness": enum("complete", "partial", "not_assessed"), "rationale": text(), "uncertainties": array(text(1024), 64),
    "method_id": ref("Name"), "method_version": ref("Version"), "contributing_finding_ids": array(ref("FindingId")),
    "conflicting_evidence_ids": array(ref("EvidenceId"))})
D["ReportSnapshot"] = versioned({"id": ref("SnapshotId"), "investigation_id": ref("InvestigationId"), "run_id": ref("RunId"),
    "created_at": ref("Timestamp"), "run_state": enum("completed", "partial", "failed", "cancelled", "interrupted"),
    "manifest": ref("VersionManifest"), "graph": ref("EvidenceGraph"), "findings": array(ref("Finding")),
    "coverage": array(ref("Coverage")), "coverage_plan": array(ref("CoverageTarget")), "assessment": ref("Assessment"),
    "sections": obj({"observed_facts": array(ref("EvidenceId")), "analyzer_indicators": array(ref("FindingId")),
        "derived_hypotheses": array(ref("FindingId")), "analyst_context": array(ref("EvidenceId")),
        "conflicting_or_missing_evidence": array(text(1024), 64), "inspection_failures": array(text(1024), 64)}),
    "safety_notice": {"const": "Absence of indicators does not establish safety."}, "snapshot_sha256": ref("Digest")})
D["RenderedReport"] = versioned({"snapshot_id": ref("SnapshotId"), "snapshot_sha256": ref("Digest"),
    "format": enum("text/plain", "text/html"), "renderer_version": ref("Version"),
    "byte_length": integer(4194304), "sha256": ref("Digest"), "untrusted_content_escaped": {"const": True},
    "source_urls_inert": {"const": True}})
D["HumanReport"] = versioned({"snapshot_id": ref("SnapshotId"), "snapshot_sha256": ref("Digest"),
    "text_mode": {"const": "plain_untrusted"}, "sections": array(obj({
        "id": enum("facts", "indicators", "hypotheses", "analyst_context", "conflicts", "inspection_failures", "coverage", "assessment"),
        "paragraphs": array(text(), 32), "evidence_ids": array(ref("EvidenceId")), "finding_ids": array(ref("FindingId"))}), 8, 8)})
D["Settings"] = versioned({"revision": integer(), "saved_report_retention_days": integer(3650, 1),
    "preserved_evidence_retention_days": nullable(integer(3650, 1)), "default_preserve_evidence": {"const": False},
    "external_enrichment": {"const": False}})
D["SettingsPatch"] = versioned({"expected_revision": integer(), "saved_report_retention_days": integer(3650, 1),
    "preserved_evidence_retention_days": nullable(integer(3650, 1))}, ("saved_report_retention_days", "preserved_evidence_retention_days"))
D["CreateRequest"] = versioned({"input_kind": {"const": "eml"}, "preserve_evidence": {"type": "boolean"},
    "profile_id": ref("Name")})
D["ReanalyzeRequest"] = versioned({"profile_id": ref("Name")})
D["SaveRequest"] = versioned({"save_report": {"const": True}})
D["PageQuery"] = obj({"limit": integer(100, 1), "cursor": nullable(text(512, "^[A-Za-z0-9_-]+$"))})
D["DeleteReceipt"] = obj({"deletion_id": ref("DeletionId"), "investigation_id": ref("InvestigationId"), "state": {"const": "pending_delete"}})
D["SaveReceipt"] = obj({"snapshot_id": ref("SnapshotId"), "saved_at": ref("Timestamp"), "expires_at": ref("Timestamp")})
for name, data in {"InvestigationResponse": ref("Investigation"), "RunResponse": ref("Run"),
    "ReportResponse": ref("ReportSnapshot"), "EvidenceResponse": ref("Evidence"), "CapabilitiesResponse": ref("VersionManifest"),
    "SettingsResponse": ref("Settings"), "SaveResponse": ref("SaveReceipt"), "DeleteResponse": ref("DeleteReceipt"),
    "HistoryResponse": obj({"items": array(ref("Investigation"), 100), "next_cursor": nullable(text(512, "^[A-Za-z0-9_-]+$"))})}.items():
    D[name] = versioned({"data": data, "diagnostic_id": ref("DiagnosticId")})
D["DeletionTask"] = versioned({"id": ref("DeletionId"), "investigation_id": ref("InvestigationId"),
    "state": enum("pending", "running", "retry", "completed"), "object_ids": array(ref("ObjectId")),
    "attempt": integer(100000), "requested_at": ref("Timestamp"), "diagnostic_id": nullable(ref("DiagnosticId"))})
D["BackupManifest"] = versioned({"created_at": ref("Timestamp"), "database_sha256": ref("Digest"),
    "database_schema_version": ref("Version"), "objects": array(ref("ObjectManifest"), 1024),
    "manifest_sha256": ref("Digest"), "encrypted_destination": {"const": True}, "automatic_external_backup": {"const": False}})

# IPC: opaque handles only. No paths, storage IDs, trust/state/assessment authority.
worker_locators = {}
for name, props in locator_variants.items():
    worker_locators[name] = {key: value for key, value in props.items() if key != "representation_id"}
    if "representation_id" in props:
        worker_locators[name]["representation_handle"] = ref("ObjectHandle")
D["WorkerLocator"] = {"oneOf": [obj({"type": {"const": name}, **props}) for name, props in worker_locators.items()]}
D["WorkerTransformation"] = obj(D["Transformation"]["properties"] | {"source_locator": ref("WorkerLocator")})
D["WorkerEvidence"] = obj({"candidate_id": ref("Candidate"), "parent_candidates": array(ref("Candidate"), 1, 1),
    "handle": ref("ObjectHandle"), "representation": representation, "transformation": ref("WorkerTransformation")})
D["WorkerFinding"] = obj({"candidate_id": ref("Candidate"), "rule_id": ref("Name"), "ruleset_version": ref("Version"),
    "analyzer": ref("Analyzer"), "category": enum("indicator", "hypothesis"), "concern": enum("informational", "low", "elevated", "high"),
    "statement": text(2048), "explanation": text(), "limitations": array(text(1024), 32, 1),
    "evidence_candidates": array(ref("Candidate"), 32, 1)})
D["WorkerCoverage"] = obj({"target_candidate": ref("Candidate"), "analyzer": ref("Analyzer"), "outcome": ref("Outcome"),
    "reason_code": ref("Name"), "limits": array(ref("Limit"), 32), "diagnostic_id": nullable(ref("DiagnosticId"))})
D["WorkerObservation"] = {"oneOf": [obj({"kind": {"const": name}, "value": ref(schema)}) for name, schema in
    (("evidence", "WorkerEvidence"), ("finding", "WorkerFinding"), ("coverage", "WorkerCoverage"))]}
payloads = {
    "challenge": obj({"nonce": ref("Digest"), "supported_versions": array(ref("Version"), 8, 1)}),
    "hello": obj({"nonce": ref("Digest"), "selected_version": {"const": "1.0.0"}, "image_digest": text(71, "^sha256:[0-9a-f]{64}$")}),
    "register": obj({"key_id": ref("Name"), "image_digest": text(71, "^sha256:[0-9a-f]{64}$")}),
    "ready": obj({"profile_id": ref("Name"), "manifest_sha256": ref("Digest")}),
    "job_assign": obj({"input_handle": ref("ObjectHandle"), "input_stream_id":ref("StreamId"), "input_sha256": ref("Digest"), "input_bytes": integer(104857600),
        "lease_expires_at": ref("Timestamp"), "manifest": ref("VersionManifest")}),
    "input_chunk_ack": obj({"stream_id":ref("StreamId"), "offset":integer(104857600), "byte_length":integer(262144,1)}),
    "input_received": obj({"handle":ref("ObjectHandle"), "stream_id":ref("StreamId"), "byte_length":integer(104857600), "sha256":ref("Digest")}),
    "heartbeat": obj({"elapsed_ms": integer(3600000)}),
    "progress": obj({"phase": ref("Name"), "completed_targets": integer(256)}),
    "observation": ref("WorkerObservation"),
    "object_offer": obj({"candidate_id": ref("Candidate"), "byte_length": integer(104857600), "sha256": ref("Digest"), "representation": representation}),
    "object_grant": obj({"candidate_id": ref("Candidate"), "handle": ref("ObjectHandle"), "stream_id": ref("StreamId")}),
    "object_begin": obj({"handle": ref("ObjectHandle"), "stream_id": ref("StreamId")}),
    "object_end": obj({"handle": ref("ObjectHandle"), "stream_id": ref("StreamId")}),
    "cancel": obj({"reason": enum("analyst_request", "deadline", "shutdown")}),
    "terminal": obj({"reason": enum("finished", "cancelled", "failed"), "evidence_count": integer(256),
        "finding_count": integer(256), "coverage_count": integer(256), "object_count": integer(256)}),
    "ack_received": obj({"message_id": ref("MessageId"), "sequence": integer()}),
    "ack_accepted": obj({"message_id": ref("MessageId"), "sequence": integer()}),
    "ack_committed": obj({"message_id": ref("MessageId"), "snapshot_id": ref("SnapshotId"), "snapshot_sha256": ref("Digest")}),
    "shutdown": obj({"reason": enum("committed", "cancelled", "failed")}),
    "shutdown_ack": obj({"reason": enum("committed", "cancelled", "failed")}),
}
prejob = {"challenge", "hello", "register", "ready"}
messages = []
for kind, payload in payloads.items():
    properties = {"schema_version": {"const": "1.0.0"}, "protocol_version": {"const": "1.0.0"},
        "type": {"const": kind}, "message_id": ref("MessageId"), "application_epoch": ref("EpochId"),
        "worker_generation": ref("GenerationId"), "sequence": integer(2**53-1, 1),
        "investigation_id": {"type": "null"} if kind in prejob else ref("InvestigationId"),
        "run_id": {"type": "null"} if kind in prejob else ref("RunId"),
        "lease_id": {"type": "null"} if kind in prejob else ref("LeaseId"), "payload": payload, "auth_tag": ref("Digest")}
    messages.append(obj(properties))
D["WorkerMessage"] = {"oneOf": messages}
bundle = {"$schema": "https://json-schema.org/draft/2020-12/schema", "$id": "urn:phishkeen:contracts:1.0.0",
    "title": "PhishKeen v1.0.0 application contracts", "$defs": D}
ROOT.mkdir(parents=True, exist_ok=True)
(ROOT / "contracts.schema.json").write_text(json.dumps(bundle, indent=2) + "\n")
(ROOT / "transformations.json").write_text(json.dumps({"version": "1.0.0", "allowed_pairs": transforms}, indent=2) + "\n")
routes = [
    ("POST", "/api/v1/investigations", "CreateRequest", "InvestigationResponse", 201),
    ("PUT", "/api/v1/investigations/{id}/input", "raw_eml", "RunResponse", 202),
    ("GET", "/api/v1/investigations/{id}", None, "InvestigationResponse", 200),
    ("GET", "/api/v1/runs/{id}", None, "RunResponse", 200),
    ("POST", "/api/v1/runs/{id}/cancel", "Empty", "RunResponse", 202),
    ("GET", "/api/v1/runs/{id}/report", None, "ReportResponse", 200),
    ("GET", "/api/v1/runs/{id}/evidence/{evidence_id}", None, "EvidenceResponse", 200),
    ("POST", "/api/v1/runs/{id}/save", "SaveRequest", "SaveResponse", 200),
    ("POST", "/api/v1/investigations/{id}/reanalyze", "ReanalyzeRequest", "RunResponse", 202),
    ("GET", "/api/v1/history", None, "HistoryResponse", 200),
    ("DELETE", "/api/v1/investigations/{id}", None, "DeleteResponse", 202),
    ("GET", "/api/v1/capabilities", None, "CapabilitiesResponse", 200),
    ("GET", "/api/v1/settings", None, "SettingsResponse", 200),
    ("PATCH", "/api/v1/settings", "SettingsPatch", "SettingsResponse", 200),
]
route_objects = []
for method, path, request, response, code in routes:
    params = {"id": "RunId" if "/runs/" in path else "InvestigationId"} if "{id}" in path else {}
    if "{evidence_id}" in path: params["evidence_id"] = "EvidenceId"
    route_objects.append({"method": method, "path": path, "request": request, "response": response,
        "success_status": code, "path_parameters": params, "query": "PageQuery" if path.endswith("/history") else None,
        "session_required": True, "csrf_required": method != "GET", "error_schema": "Error"})
    if path.endswith("/input"): route_objects[-1]["response_states"] = ["queued"]
    if path.endswith("/reanalyze"): route_objects[-1]["response_states"] = ["queued"]
    if path.endswith("/cancel"): route_objects[-1]["response_states"] = ["cancelling", "cancelled"]
    if method == "POST" and path == "/api/v1/investigations": route_objects[-1]["response_states"] = ["awaiting_input"]
(ROOT / "api-routes.json").write_text(json.dumps({"api_version": "1.0.0", "routes": route_objects, "error_status": error_codes,
    "raw_input": {"content_type": "application/octet-stream", "content_encoding": "identity", "body_kind": "raw_eml",
                  "actual_byte_count_required": True, "parser_before_finalization": False}}, indent=2) + "\n")
(ROOT / "limits.json").write_text(json.dumps({"version": "1.0.0", "status": "provisional_validation_targets",
    "control_frame_bytes": 65536, "binary_chunk_bytes": 262144, "json_depth": 16, "collection_items": 256,
    "control_messages":4096,
    "string_characters": 8192, "cumulative_output_bytes": 104857600, "objects": 256,
    "unacknowledged_messages": 8, "unacknowledged_bytes": 1048576,
    "heartbeat_ms": 5000, "heartbeat_expiry_ms": 15000, "frame_deadline_ms": 10000,
    "blocked_write_ms": 10000, "lease_ms": 120000, "replay_grace_ms": 15000,
    "upload_bytes": 26214400, "upload_idle_ms": 10000, "upload_duration_ms": 120000,
    "concurrent_uploads": 1, "active_runs": 1, "queued_runs": 1}, indent=2) + "\n")
print("Generated", len(D), "definitions and", len(routes), "API routes")
