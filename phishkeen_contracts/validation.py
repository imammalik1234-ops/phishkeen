import hashlib
import json
import math
from datetime import datetime
from functools import lru_cache
from pathlib import Path
import uuid
from jsonschema import Draft202012Validator, FormatChecker

ROOT = Path(__file__).resolve().parents[1] / "docs/contracts/v1"
BUNDLE = json.loads((ROOT / "contracts.schema.json").read_text())
LIMITS = json.loads((ROOT / "limits.json").read_text())
ROUTES = json.loads((ROOT / "api-routes.json").read_text())
TRANSFORMS = json.loads((ROOT / "transformations.json").read_text())["allowed_pairs"]
FORMATS = FormatChecker()


@FORMATS.checks("date-time", raises=ValueError)
def utc_timestamp(value):
    if not isinstance(value, str): return True
    datetime.fromisoformat(value.replace("Z", "+00:00"))
    return True


class ContractError(ValueError):
    """Safe stable diagnostic category; never embed untrusted input values."""
    def __init__(self, code, path=()):
        self.code, self.path = code, tuple(path)
        super().__init__(code)


def require(condition, code):
    if not condition:
        raise ContractError(code)


def identifier(kind):
    prefixes = {"investigation": "inv", "run": "run", "evidence": "ev", "object": "obj", "finding": "find",
        "snapshot": "snap", "epoch": "epoch", "generation": "gen", "lease": "lease", "diagnostic": "diag",
        "message": "msg", "stream": "stream", "handle": "handle", "deletion": "del"}
    return prefixes[kind] + "_" + str(uuid.uuid4())


def bounds(value, depth=0, collection_limit=1024):
    require(depth <= LIMITS["json_depth"], "JSON_DEPTH")
    if isinstance(value, str):
        require(len(value) <= LIMITS["string_characters"], "STRING_LIMIT")
        require(not any(0xD800 <= ord(char) <= 0xDFFF for char in value), "INVALID_UNICODE")
    elif isinstance(value, (dict, list)):
        require(len(value) <= collection_limit, "COLLECTION_LIMIT")
        if isinstance(value, dict):
            for key, child in value.items():
                require(isinstance(key, str), "INVALID_KEY")
                bounds(key, depth+1, collection_limit)
                bounds(child, depth+1, collection_limit)
        else:
            for child in value:
                bounds(child, depth+1, collection_limit)
    elif isinstance(value, float):
        raise ContractError("NON_INTEGER_NUMBER")
    elif isinstance(value, int):
        require(-(2**53-1) <= value <= 2**53-1, "INTEGER_RANGE")
    elif value is not None and not isinstance(value, bool):
        raise ContractError("INVALID_JSON_TYPE")


def canonical(value):
    bounds(value)
    return json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":"), allow_nan=False).encode("utf-8")


def digest(value):
    return hashlib.sha256(canonical(value)).hexdigest()


def load_json(raw, maximum=4194304, ipc=False):
    require(isinstance(raw, bytes) and len(raw) <= maximum, "PAYLOAD_SIZE")
    try:
        text = raw.decode("utf-8", errors="strict")
        # Reject excessive nesting before json.loads can recurse/allocate a tree.
        depth, quoted, escaped = 0, False, False
        for char in text:
            if quoted:
                if escaped: escaped = False
                elif char == "\\": escaped = True
                elif char == '"': quoted = False
            elif char == '"': quoted = True
            elif char in "[{":
                depth += 1
                require(depth <= LIMITS["json_depth"], "JSON_DEPTH")
            elif char in "]}": depth -= 1
        def pairs(items):
            result = {}
            for key, value in items:
                require(key not in result, "DUPLICATE_KEY")
                result[key] = value
            return result
        def noninteger(_): raise ContractError("NON_INTEGER_NUMBER")
        value = json.loads(text, object_pairs_hook=pairs, parse_float=noninteger, parse_constant=noninteger)
    except (UnicodeError, json.JSONDecodeError, RecursionError, ValueError) as error:
        if isinstance(error, ContractError): raise
        raise ContractError("INVALID_JSON") from None
    bounds(value, collection_limit=LIMITS["collection_items"] if ipc else 1024)
    return value


@lru_cache
def validator(name):
    require(name in BUNDLE["$defs"], "UNKNOWN_SCHEMA")
    schema = {"$schema": BUNDLE["$schema"], "$defs": BUNDLE["$defs"], "$ref": "#/$defs/" + name}
    return Draft202012Validator(schema, format_checker=FORMATS)


@lru_cache(maxsize=1)
def worker_validators():
    """Index disjoint v1 message branches without weakening their schemas.

    Every alternative requires its own unique string type constant. Therefore
    only that branch can match; validating all 21 alternatives for every ACK
    wastes the same absolute budget used by analysis and result transfer.
    Fail closed if a future schema no longer has this discriminator property.
    """
    definition = BUNDLE["$defs"]["WorkerMessage"]
    require(set(definition) == {"oneOf"}, "WORKER_SCHEMA_DISCRIMINATOR")
    result = {}
    for index, branch in enumerate(definition["oneOf"]):
        discriminator = branch.get("properties", {}).get("type", {})
        kind = discriminator.get("const")
        require(branch.get("type") == "object" and "type" in branch.get("required", [])
                and set(discriminator) == {"const"} and isinstance(kind, str)
                and kind not in result, "WORKER_SCHEMA_DISCRIMINATOR")
        schema = {"$schema": BUNDLE["$schema"], "$defs": BUNDLE["$defs"],
                  "$ref": "#/$defs/WorkerMessage/oneOf/" + str(index)}
        result[kind] = Draft202012Validator(schema, format_checker=FORMATS)
    require(bool(result), "WORKER_SCHEMA_DISCRIMINATOR")
    return result


def validate(name, value):
    bounds(value, collection_limit=256 if name == "WorkerMessage" else 1024)
    selected = validator(name)
    if name == "WorkerMessage":
        kind = value.get("type") if isinstance(value, dict) else None
        require(isinstance(kind, str) and kind in worker_validators(), "SCHEMA_INVALID")
        selected = worker_validators()[kind]
    error = next(selected.iter_errors(value), None)
    if error:
        raise ContractError("SCHEMA_INVALID", error.absolute_path)
    return value


def verify_object(manifest, actual_bytes):
    validate("ObjectManifest", manifest)
    require(isinstance(actual_bytes, bytes), "BYTES_REQUIRED")
    require(len(actual_bytes) == manifest["byte_length"], "OBJECT_LENGTH")
    require(hashlib.sha256(actual_bytes).hexdigest() == manifest["sha256"], "OBJECT_DIGEST")
    if manifest["character_length"] is not None:
        try: length = len(actual_bytes.decode("utf-8"))
        except UnicodeError: raise ContractError("OBJECT_ENCODING") from None
        require(length == manifest["character_length"], "CHARACTER_LENGTH")


def unique(items, key="id"):
    result = {}
    for item in items:
        require(item[key] not in result, "DUPLICATE_ID")
        result[item[key]] = item
    return result


def check_locator(locator, parent_object):
    kind = locator["type"]
    if kind in ("original_bytes", "derived_text", "embedded_object"):
        require(locator["representation_id"] == parent_object["id"], "LOCATOR_REPRESENTATION")
    if kind in ("original_bytes", "derived_text"):
        require(locator["start"] <= locator["end"], "LOCATOR_RANGE")
        if kind == "original_bytes":
            require(parent_object["representation"] == "raw_eml", "LOCATOR_REPRESENTATION")
            maximum = parent_object["byte_length"]
        else:
            maximum = parent_object["character_length"]
            require(maximum is not None, "LOCATOR_CHARACTER_LENGTH")
        require(locator["end"] <= maximum, "LOCATOR_RANGE")


def validate_graph(graph, actual_objects=None):
    validate("EvidenceGraph", graph)
    objects, nodes = unique(graph["objects"]), unique(graph["evidence"])
    require(len(objects) <= LIMITS["objects"], "OBJECT_COUNT")
    require(sum(o["byte_length"] for o in objects.values()) <= LIMITS["cumulative_output_bytes"], "OUTPUT_LIMIT")
    for entity in list(objects.values()) + list(nodes.values()):
        require(entity["investigation_id"] == graph["investigation_id"] and entity["run_id"] == graph["run_id"], "CROSS_SCOPE")
    roots = []
    require(all(node["object_id"] in objects for node in nodes.values()), "MISSING_OBJECT")
    for node in nodes.values():
        require(node["object_id"] in objects, "MISSING_OBJECT")
        material = objects[node["object_id"]]
        require(node["kind"] == node["representation"] == material["representation"], "REPRESENTATION")
        require(node["sha256"] == material["sha256"], "EVIDENCE_DIGEST")
        if not node["parent_ids"]:
            require(node["representation"] == "raw_eml" and node["trust"] == "application_verified_bytes", "ROOT_EVIDENCE")
            roots.append(node)
        else:
            require(node["trust"] != "application_verified_bytes", "UNVERIFIED_SEMANTICS")
        require(all(parent in nodes for parent in node["parent_ids"]), "UNKNOWN_PARENT")
        require(node["id"] not in node["parent_ids"], "SELF_REFERENCE")
        source = objects[nodes[node["parent_ids"][0]]["object_id"]] if node["parent_ids"] else material
        check_locator(node["locator"], source)
    require(len(roots) == 1, "ROOT_COUNT")
    incoming = {key: set() for key in nodes}
    seen_edges = set()
    for edge in graph["edges"]:
        parent_id, child_id = edge["parent_id"], edge["child_id"]
        require(parent_id in nodes and child_id in nodes, "UNKNOWN_PARENT")
        require((parent_id, child_id) not in seen_edges, "DUPLICATE_EDGE")
        seen_edges.add((parent_id, child_id))
        require(parent_id != child_id, "SELF_REFERENCE")
        parent, child = nodes[parent_id], nodes[child_id]
        pair = [parent["representation"], child["representation"]]
        require(pair in TRANSFORMS[edge["transformation"]["name"]], "TRANSFORMATION_PAIR")
        require(edge["child_sha256"] == child["sha256"], "EVIDENCE_DIGEST")
        check_locator(edge["transformation"]["source_locator"], objects[parent["object_id"]])
        incoming[child_id].add(parent_id)
    for key, node in nodes.items():
        require(incoming[key] == set(node["parent_ids"]), "PARENT_EDGE_MISMATCH")
    visiting, visited = set(), set()
    def visit(key):
        require(key not in visiting, "CYCLE")
        if key in visited: return
        visiting.add(key)
        for parent in incoming[key]: visit(parent)
        visiting.remove(key); visited.add(key)
    for key in nodes: visit(key)
    if actual_objects is not None:
        for key, material in objects.items():
            if material["storage_state"] == "available":
                require(key in actual_objects, "MISSING_OBJECT_BYTES")
                verify_object(material, actual_objects[key])
    return nodes


def validate_manifest(manifest):
    validate("VersionManifest", manifest)
    analyzers = unique(manifest["analyzers"])
    require(analyzers.get(manifest["parser"]["id"]) == manifest["parser"], "UNKNOWN_PARSER")
    unique(manifest["capabilities"])
    for capability in manifest["capabilities"]:
        analyzer = capability["analyzer"]
        if analyzer is not None:
            require(analyzer["id"] in analyzers and analyzers[analyzer["id"]] == analyzer, "UNKNOWN_ANALYZER")
        if capability["status"] == "qualified":
            require(capability["qualification_id"] is not None and analyzer is not None, "UNQUALIFIED_CAPABILITY")
            require(manifest["profile_id"] in manifest["qualified_profiles"], "UNQUALIFIED_PROFILE")


def validate_run(run):
    validate("Run", run)
    validate_manifest(run["manifest"])
    terminal = run["state"] in {"completed", "partial", "failed", "cancelled", "interrupted"}
    require((run["ended_at"] is not None) == terminal, "RUN_TIMESTAMP")
    if run["state"] in {"running", "finalizing"}:
        require(run["started_at"] is not None and run["worker_generation"] is not None, "RUN_ASSIGNMENT")
    if run["state"] in {"awaiting_input", "receiving", "queued"}:
        require(run["started_at"] is None and run["worker_generation"] is None, "RUN_ASSIGNMENT")
    if run["state"] in {"completed", "partial"}:
        require(run["assessment_id"] is not None and run["started_at"] is not None, "RUN_ASSESSMENT")
    times = [datetime.fromisoformat(run[key].replace("Z", "+00:00")) for key in ("created_at", "started_at", "ended_at") if run[key] is not None]
    require(times == sorted(times), "TIMESTAMP_ORDER")


def validate_report(report):
    validate("ReportSnapshot", report)
    validate_manifest(report["manifest"])
    nodes = validate_graph(report["graph"])
    scope = (report["investigation_id"], report["run_id"])
    require(scope == (report["graph"]["investigation_id"], report["graph"]["run_id"]), "CROSS_SCOPE")
    findings = unique(report["findings"])
    analyzers = unique(report["manifest"]["analyzers"])
    for node in nodes.values():
        if node["analyzer"] is not None:
            require(analyzers.get(node["analyzer"]["id"]) == node["analyzer"], "UNKNOWN_ANALYZER")
    for edge in report["graph"]["edges"]:
        analyzer = edge["transformation"]["analyzer"]
        require(analyzers.get(analyzer["id"]) == analyzer, "UNKNOWN_ANALYZER")
    for finding in findings.values():
        require(scope == (finding["investigation_id"], finding["run_id"]), "CROSS_SCOPE")
        require(all(key in nodes for key in finding["evidence_ids"]), "UNKNOWN_EVIDENCE")
        require(analyzers.get(finding["analyzer"]["id"]) == finding["analyzer"], "UNKNOWN_ANALYZER")
        require(finding["ruleset_version"] == report["manifest"]["ruleset_version"], "RULESET_VERSION")
    coverage_keys = set()
    plan = set()
    for target in report["coverage_plan"]:
        require(target["target_id"] in nodes and analyzers.get(target["analyzer"]["id"]) == target["analyzer"], "COVERAGE_PLAN")
        key = (target["target_id"], target["analyzer"]["id"])
        require(key not in plan, "DUPLICATE_COVERAGE_PLAN")
        plan.add(key)
    for coverage in report["coverage"]:
        require(coverage["target_id"] in nodes, "UNKNOWN_EVIDENCE")
        require(analyzers.get(coverage["analyzer"]["id"]) == coverage["analyzer"], "UNKNOWN_ANALYZER")
        key = (coverage["target_id"], coverage["analyzer"]["id"])
        require(key not in coverage_keys, "DUPLICATE_COVERAGE"); coverage_keys.add(key)
        check_coverage(coverage)
    require(coverage_keys == plan, "MISSING_COVERAGE")
    sections = report["sections"]
    for section, trust in (("observed_facts", "application_verified_bytes"), ("analyst_context", "analyst_confirmed")):
        require(all(key in nodes and nodes[key]["trust"] == trust for key in sections[section]), "REPORT_TRUST")
    for section, category in (("analyzer_indicators", "indicator"), ("derived_hypotheses", "hypothesis")):
        expected = {key for key, item in findings.items() if item["category"] == category}
        require(set(sections[section]) == expected, "REPORT_SECTIONS")
    assessment = report["assessment"]
    require(set(assessment["contributing_finding_ids"]) <= findings.keys(), "UNKNOWN_FINDING")
    require(set(assessment["conflicting_evidence_ids"]) <= nodes.keys(), "UNKNOWN_EVIDENCE")
    complete = bool(report["coverage"]) and all(item["outcome"] == "completed" for item in report["coverage"])
    if report["run_state"] == "completed":
        require(complete and assessment["completeness"] == "complete", "REPORT_COVERAGE")
    elif report["run_state"] == "partial":
        require(not complete and assessment["completeness"] == "partial", "REPORT_COVERAGE")
    else:
        require(assessment["concern"] == "undetermined" and assessment["completeness"] != "complete", "INTERRUPTED_ASSESSMENT")
    unsigned = {key: value for key, value in report.items() if key != "snapshot_sha256"}
    require(digest(unsigned) == report["snapshot_sha256"], "SNAPSHOT_DIGEST")


def check_coverage(item):
    if item["outcome"] == "failed": require(item["diagnostic_id"] is not None, "COVERAGE_DIAGNOSTIC")
    if item["outcome"] == "limit_exceeded": require(bool(item["limits"]), "COVERAGE_LIMIT")


def validate_api_request(method, route, params, query, body, *, authorized, csrf, origin, content_type=None, content_encoding="identity"):
    entry = next((item for item in ROUTES["routes"] if item["method"] == method and item["path"] == route), None)
    require(entry is not None, "NOT_FOUND")
    require(authorized, "UNAUTHORIZED")
    if entry["csrf_required"]: require(csrf and origin, "CSRF_FAILED")
    require(set(params) == set(entry["path_parameters"]), "INVALID_IDENTIFIER")
    for key, schema in entry["path_parameters"].items():
        try: validate(schema, params[key])
        except ContractError: raise ContractError("INVALID_IDENTIFIER") from None
    if entry["query"] is None: require(query == {}, "INVALID_REQUEST")
    else: validate(entry["query"], query)
    if entry["request"] == "raw_eml":
        require(body is None and content_type == "application/octet-stream" and content_encoding == "identity", "UNSUPPORTED_INPUT")
        # Contract metadata check only. No upload receipt/parsing implementation.
    elif entry["request"] is None: require(body is None, "INVALID_REQUEST")
    else:
        validate(entry["request"], body)
        if entry["request"] == "SettingsPatch": require(len(body) > 2, "EMPTY_PATCH")


def validate_api_response(method, route, status, body):
    entry = next((item for item in ROUTES["routes"] if item["method"] == method and item["path"] == route), None)
    require(entry is not None, "NOT_FOUND")
    if status >= 400:
        validate("Error", body)
        require(ROUTES["error_status"][body["error"]["code"]] == status, "ERROR_STATUS")
    else:
        require(status == entry["success_status"], "HTTP_STATUS")
        validate(entry["response"], body)
        schema = entry["response"]
        if "response_states" in entry:
            state = body["data"]["state"] if schema == "RunResponse" else body["data"]["status"]
            require(state in entry["response_states"], "API_RESPONSE_STATE")
        if schema == "ReportResponse": validate_report(body["data"])
        if schema == "RunResponse": validate_run(body["data"])
        if schema == "CapabilitiesResponse": validate_manifest(body["data"])
        if schema == "InvestigationResponse":
            require(body["data"]["current_run_id"] in body["data"]["run_ids"], "CURRENT_RUN")


def public_error(code):
    require(code in ROUTES["error_status"], "UNKNOWN_ERROR_CODE")
    # The caller cannot inject an exception string, source content or stack trace.
    retry = code in {"QUEUE_BUSY", "WORKER_UNAVAILABLE", "UPLOAD_TIMEOUT"}
    message = "The request could not be completed. See the diagnostic identifier."
    return {"schema_version": "1.0.0", "error": {"code": code, "message": message, "retryable": retry, "diagnostic_id": identifier("diagnostic")}}


def validate_human_report(view, snapshot):
    validate("HumanReport", view)
    validate_report(snapshot)
    require(view["snapshot_id"] == snapshot["id"] and view["snapshot_sha256"] == snapshot["snapshot_sha256"], "REPORT_SOURCE")
    sections = ["facts", "indicators", "hypotheses", "analyst_context", "conflicts", "inspection_failures", "coverage", "assessment"]
    require([section["id"] for section in view["sections"]] == sections, "REPORT_SECTIONS")
    evidence = {item["id"] for item in snapshot["graph"]["evidence"]}
    findings = {item["id"] for item in snapshot["findings"]}
    for section in view["sections"]:
        require(set(section["evidence_ids"]) <= evidence and set(section["finding_ids"]) <= findings, "UNKNOWN_EVIDENCE")
    source_sections = {"facts":"observed_facts", "indicators":"analyzer_indicators", "hypotheses":"derived_hypotheses", "analyst_context":"analyst_context"}
    for section in view["sections"]:
        if section["id"] in source_sections:
            key = "finding_ids" if section["id"] in {"indicators", "hypotheses"} else "evidence_ids"
            require(set(section[key]) == set(snapshot["sections"][source_sections[section["id"]]]), "REPORT_SECTIONS")
