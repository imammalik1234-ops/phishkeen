"""Strict byte, structural and cross-descriptor validation for untrusted results."""
import base64
import binascii
import hashlib
import re

from jsonschema import Draft202012Validator
from phishkeen_contracts.validation import ContractError, canonical, load_json, require
from .schema import SCHEMA


def part_id(path):
    return "part:" + (".".join(map(str, path)) if path else "root")


def validate(name, value):
    schema = {"$schema": SCHEMA["$schema"], "$defs": SCHEMA["$defs"], "$ref": "#/$defs/" + name}
    require(next(Draft202012Validator(schema).iter_errors(value), None) is None, "DESCRIPTOR_SCHEMA")


def encode_bundle(message, parts):
    objects = []
    for value in [message, *parts]:
        raw = canonical(value)
        objects.append({"representation": value["kind"], "sha256": hashlib.sha256(raw).hexdigest(),
                        "byte_length": len(raw), "bytes_base64": base64.b64encode(raw).decode("ascii")})
    # Bundle strings exceed the generic v1 8192-character bound; its explicit
    # schema and outer byte ceiling are checked before any base64 decoding.
    import json
    return json.dumps({"descriptor_version": "1.0.0", "objects": objects}, ensure_ascii=False,
                      sort_keys=True, separators=(",", ":")).encode("utf-8")


def _base64(value):
    try:
        decoded = base64.b64decode(value, validate=True)
        require(base64.b64encode(decoded).decode("ascii") == value, "DESCRIPTOR_ENCODING")
        return decoded
    except (ValueError, binascii.Error):
        raise ContractError("DESCRIPTOR_ENCODING") from None


def decode_bundle(raw, policy, *, input_sha256, input_bytes):
    require(isinstance(raw, bytes) and len(raw) <= policy.transport_bytes, "PARSER_OUTPUT_LIMIT")
    # load_json's string ceiling applies to descriptors, but not the bounded
    # outer base64 transport. Reject duplicate keys/non-integers/depth there too.
    from .json_transport import load_transport
    bundle = load_transport(raw, policy.transport_bytes)
    validate("Bundle", bundle)
    require(1 <= len(bundle["objects"]) <= policy.mime_parts + 1, "DESCRIPTOR_COUNT")
    values, materials = [], []
    retained = 0
    for item in bundle["objects"]:
        require(item["byte_length"] <= policy.retained_bytes - retained, "PARSER_OUTPUT_LIMIT")
        require(len(item["bytes_base64"]) == 4 * ((item["byte_length"] + 2) // 3), "OBJECT_LENGTH")
        material = _base64(item["bytes_base64"])
        require(len(material) == item["byte_length"], "OBJECT_LENGTH")
        require(hashlib.sha256(material).hexdigest() == item["sha256"], "OBJECT_DIGEST")
        value = load_json(material, maximum=policy.retained_bytes)
        validate("ParsedMessage" if item["representation"] == "parsed_message" else "MimePart", value)
        require(value["kind"] == item["representation"] and canonical(value) == material, "DESCRIPTOR_CANONICAL")
        values.append(value)
        materials.append(material)
        retained += len(material)
    message, parts = values[0], values[1:]
    require(message["kind"] == "parsed_message" and all(p["kind"] == "mime_part" for p in parts), "DESCRIPTOR_ORDER")
    validate_inventory(message, parts, policy, input_sha256=input_sha256, input_bytes=input_bytes)
    return message, parts, materials


def validate_inventory(message, parts, policy, *, input_sha256, input_bytes):
    validate("ParsedMessage", message)
    require(message["input_sha256"] == input_sha256 and message["input_bytes"] == input_bytes, "INPUT_INTEGRITY")
    require(input_bytes <= policy.raw_input_bytes and message["policy_sha256"] == policy.sha256, "PARSER_POLICY")
    require(len(parts) <= policy.mime_parts, "MIME_PART_LIMIT")
    require(sum(len(canonical(p)) for p in parts) <= policy.metadata_bytes, "METADATA_LIMIT")
    require(sum(len(canonical(p)) for p in [message, *parts]) <= policy.retained_bytes, "RETAINED_LIMIT")
    nodes = {}
    for part in parts:
        validate("MimePart", part)
        path, key = part["path"], part["part_id"]
        require(key == part_id(path) and key not in nodes, "MIME_IDENTITY")
        require(len(path) <= policy.mime_depth, "MIME_DEPTH_LIMIT")
        require(part["encoded_body_bytes"] <= input_bytes, "MIME_BODY_LENGTH")
        expected_parent = part_id(path[:-1]) if path else None
        require(part["parent_part_id"] == expected_parent, "MIME_PARENT")
        require(not path or expected_parent in nodes, "MIME_ORDER")
        require(len(part["headers"]) <= policy.header_count, "HEADER_COUNT_LIMIT")
        occurrences = {}
        header_bytes = 0
        for index, header in enumerate(part["headers"]):
            require(re.fullmatch(r"[A-Za-z0-9-]+", header["name"]) is not None, "HEADER_NAME")
            name = header["name"].lower()
            require(header["index"] == index and header["header_id"] == f"{key}/h{index}", "HEADER_IDENTITY")
            require(header["occurrence"] == occurrences.get(name, 0), "HEADER_OCCURRENCE")
            occurrences[name] = header["occurrence"] + 1
            raw_value = _base64(header["raw_value_base64"])
            require(len(raw_value) <= policy.header_value_bytes, "HEADER_VALUE_LIMIT")
            header_bytes += len(header["name"]) + 1 + len(raw_value) + 1
            require(header_bytes <= policy.header_bytes, "HEADER_BYTES_LIMIT")
            if header["decoded_value"] is not None:
                require(len(header["decoded_value"].encode("utf-8")) <= policy.header_value_bytes, "HEADER_VALUE_LIMIT")
        require(not part["complete"] or (part["headers_complete"] and part["children_complete"]
                                         and not part["truncated"] and not part["defects"]
                                         and not any(h["decode_defects"] for h in part["headers"])), "MIME_COMPLETENESS")
        nodes[key] = part
    expected_ids = [p["part_id"] for p in parts]
    require(message["part_ids"] == expected_ids, "MIME_INVENTORY")
    require(message["root_part_id"] == ("part:root" if parts else None), "MIME_ROOT")
    for part in parts:
        children = [p["part_id"] for p in parts if p["parent_part_id"] == part["part_id"]]
        require(part["child_part_ids"] == children, "MIME_CHILDREN")
        require([nodes[c]["path"][-1] for c in children] == list(range(len(children))), "MIME_PATH")
        require(not children or part["body_kind"] in {"multipart", "embedded_message"}, "MIME_STRUCTURE")
        if part["complete"] and part["body_kind"] == "embedded_message":
            require(len(children) == 1, "MIME_STRUCTURE")
        if part["complete"] and part["body_kind"] == "multipart":
            require(bool(children), "MIME_STRUCTURE")
    preorder = []

    def visit(key):
        preorder.append(key)
        for child in nodes[key]["child_part_ids"]:
            visit(child)

    if parts:
        visit("part:root")
    require(preorder == expected_ids, "MIME_ORDER")
    require(message["truncated"] == any(p["truncated"] for p in parts), "MESSAGE_TRUNCATION")
    seen_limits = set()
    for item in message["limits"]:
        field = "header_value_bytes" if item["name"] == "decoded_header_bytes" else item["name"]
        require(field in {"header_bytes", "header_count", "header_value_bytes", "metadata_bytes",
                          "mime_depth", "mime_parts"}, "UNKNOWN_PARSER_LIMIT")
        require(item["name"] not in seen_limits and item["maximum"] == getattr(policy, field), "PARSER_LIMIT_POLICY")
        require(item["observed"] is None or item["observed"] > item["maximum"], "PARSER_LIMIT_OBSERVED")
        seen_limits.add(item["name"])
    require(not message["complete"] or (bool(parts) and all(p["complete"] for p in parts)
                                         and not message["truncated"] and not message["limits"]
                                         and not message["reasons"]), "MESSAGE_COMPLETENESS")
    require((message["outcome"] == "completed") == message["complete"], "PARSER_OUTCOME")
    require((message["outcome"] == "limit_exceeded") == bool(message["limits"]), "PARSER_LIMITS")
    require(message["complete"] or bool(message["reasons"]), "PARSER_REASON")
