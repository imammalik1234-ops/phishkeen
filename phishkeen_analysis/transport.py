"""Closed child-output admission; no paths, execution hints or authority fields."""
import base64
import binascii
import json

from phishkeen_contracts.validation import TRANSFORMS, canonical, require, validate
from phishkeen_parser.contracts import decode_bundle, encode_bundle
from phishkeen_parser.json_transport import load_transport
from . import ANALYZERS, RULES, finding
from .pipeline import MAX_BYTES, MAX_NODES, MAX_FINDINGS


def encode(value):
    return json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":")).encode("utf-8")


def decode(raw, policy, *, input_sha256, input_bytes):
    value = load_transport(raw, policy.transport_bytes)
    require(type(value) is dict and set(value) == {"analysis_version", "message", "parts", "nodes", "findings", "coverage"}
            and value["analysis_version"] == "1.0.0", "ANALYSIS_BUNDLE")
    require(type(value["parts"]) is list and len(value["parts"]) <= policy.mime_parts, "MIME_PART_LIMIT")
    message, parts, materials = decode_bundle(encode_bundle(value["message"], value["parts"]), policy,
        input_sha256=input_sha256, input_bytes=input_bytes)
    require(type(value["nodes"]) is list and len(value["nodes"]) <= MAX_NODES
            and len(materials) + len(value["nodes"]) <= 255, "ANALYSIS_OBJECT_LIMIT")
    parents = {"descriptor_" + str(i): v["kind"] for i, v in enumerate([message, *parts])}
    total = sum(map(len, materials))
    used, decoded_nodes = 0, []
    transform_engines = {"decode_transfer": {ANALYZERS[n]["id"] for n in ("url", "attachment", "qr")},
                         "decode_charset": {ANALYZERS["url"]["id"]}, "extract_url": {ANALYZERS["url"]["id"]},
                         "normalize_domain": {ANALYZERS["url"]["id"]}, "identify_image": {ANALYZERS["qr"]["id"]},
                         "decode_qr": {ANALYZERS["qr"]["id"]}}
    for index, node in enumerate(value["nodes"]):
        require(type(node) is dict and set(node) == {"candidate_id", "parent_candidate", "representation", "transformation", "bytes_base64"}, "ANALYSIS_NODE")
        require(node["candidate_id"] == "analysis_" + str(index) and node["parent_candidate"] in parents, "ANALYSIS_PARENT")
        transform = node["transformation"]
        validate("Transformation", transform)
        require(transform["analyzer"] in ANALYZERS.values() and transform["source_locator"] == {"type": "message"}, "ANALYSIS_PROVENANCE")
        require(transform["analyzer"]["id"] in transform_engines.get(transform["name"], set()), "ANALYSIS_PROVENANCE")
        require([parents[node["parent_candidate"]], node["representation"]] in TRANSFORMS[transform["name"]], "TRANSFORMATION_PAIR")
        encoded = node["bytes_base64"]
        require(type(encoded) is str and len(encoded) <= 4 * ((MAX_BYTES + 2) // 3), "ANALYSIS_BYTES")
        try:
            material = base64.b64decode(encoded, validate=True)
        except (ValueError, binascii.Error):
            require(False, "ANALYSIS_BYTES")
        require(base64.b64encode(material).decode("ascii") == encoded, "ANALYSIS_BYTES")
        used += len(material)
        require(used <= MAX_BYTES and total + used <= policy.retained_bytes, "ANALYSIS_BYTES")
        if node["representation"] in {"decoded_text", "extracted_url", "normalized_domain"}:
            try:
                text = material.decode("utf-8", "strict")
            except UnicodeError:
                require(False, "ANALYSIS_TEXT_ENCODING")
            require(not any(0xD800 <= ord(c) <= 0xDFFF for c in text), "INVALID_UNICODE")
        parents[node["candidate_id"]] = node["representation"]
        decoded_nodes.append((node, material))
    require(type(value["findings"]) is list and len(value["findings"]) <= MAX_FINDINGS, "ANALYSIS_FINDINGS")
    for index, item in enumerate(value["findings"]):
        validate("WorkerFinding", item)
        require(item["candidate_id"] == "finding_" + str(index) and item["rule_id"] in RULES, "UNKNOWN_RULE")
        require(len(item["evidence_candidates"]) == 1 and item["evidence_candidates"][0] in parents, "UNKNOWN_EVIDENCE")
        expected = finding(item["rule_id"], item["evidence_candidates"][0]) | {"candidate_id": item["candidate_id"]}
        require(item == expected, "ANALYSIS_RULE_CLAIM")
        kind = RULES[item["rule_id"]][0]
        require(parents[item["evidence_candidates"][0]] == {"url": "extracted_url", "identity": "mime_part", "attachment": "decoded_bytes"}[kind], "ANALYSIS_RULE_EVIDENCE")
    require(type(value["coverage"]) is list and len(value["coverage"]) == len(ANALYZERS), "MISSING_COVERAGE")
    seen = set()
    for coverage in value["coverage"]:
        validate("WorkerCoverage", coverage)
        analyzer = coverage["analyzer"]
        require(analyzer in ANALYZERS.values() and analyzer["id"] not in seen and coverage["target_candidate"] == "input", "INVENTED_COVERAGE")
        require(coverage["outcome"] in {"completed", "partial"} and coverage["limits"] == [] and coverage["diagnostic_id"] is None, "ANALYSIS_COVERAGE")
        require(coverage["outcome"] != "completed" or coverage["reason_code"] == "static_inspection_completed", "ANALYSIS_COVERAGE")
        seen.add(analyzer["id"])
    return message, parts, materials, decoded_nodes, value["findings"], value["coverage"]
