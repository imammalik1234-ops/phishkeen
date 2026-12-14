"""Descriptor v1 schema source. No changes to the API/IPC v1.0.0 bundle."""


def obj(properties):
    return {"type": "object", "properties": properties, "required": list(properties),
            "additionalProperties": False}


def text(maximum=128, pattern=None):
    value = {"type": "string", "maxLength": maximum}
    if pattern:
        value["pattern"] = pattern
    return value


def integer(maximum, minimum=0):
    return {"type": "integer", "minimum": minimum, "maximum": maximum}


def array(items, maximum=254):
    return {"type": "array", "items": items, "maxItems": maximum}


def nullable(value):
    return {"anyOf": [value, {"type": "null"}]}


def ref(name):
    return {"$ref": "#/$defs/" + name}


VERSION = {"const": "1.0.0"}
BOOL = {"type": "boolean"}
HASH = text(64, "^[0-9a-f]{64}$")
PART_ID = text(128, r"^part:(root|[0-9]+(?:\.[0-9]+)*)$")
OUTCOME = {"enum": ["completed", "partial", "unsupported", "limit_exceeded", "failed"]}
DEFS = {
    "Limit": obj({"name": text(128, "^[a-z_]+$"), "maximum": integer(2**53 - 1),
                  "observed": nullable(integer(2**53 - 1)),
                  "unit": {"enum": ["bytes", "items", "depth", "milliseconds"]}}),
    "Header": obj({"header_id": text(160), "index": integer(127),
                   "name": text(128, "^[A-Za-z0-9-]+$"), "occurrence": integer(127),
                   "raw_value_base64": text(5464, "^[A-Za-z0-9+/]*={0,2}$"),
                   "decoded_value": nullable(text(4096)), "decode_defects": array(text(128), 32)}),
    "MimePart": obj({
        "descriptor_version": VERSION, "kind": {"const": "mime_part"}, "part_id": PART_ID,
        "path": array(integer(1023), 20), "parent_part_id": nullable(PART_ID),
        "child_part_ids": array(PART_ID), "headers": array(ref("Header"), 128),
        "headers_complete": BOOL, "children_complete": BOOL,
        "declared": obj({"content_type": nullable(text(256)), "disposition": nullable(text(128)),
                         "transfer_encoding": nullable(text(128)), "filename": nullable(text(1024))}),
        "effective_content_type": text(256),
        "body_kind": {"enum": ["plain_text", "html", "multipart", "attachment", "embedded_message", "opaque"]},
        "encoded_body_bytes": integer(104857600), "defects": array(text(128), 32),
        "complete": BOOL, "truncated": BOOL,
    }),
    "ParsedMessage": obj({
        "descriptor_version": VERSION, "kind": {"const": "parsed_message"},
        "parser": obj({"id": {"const": "phishkeen.mime_inventory"}, "version": VERSION,
                       "python_version": text(32, r"^[0-9]+\.[0-9]+\.[0-9]+$")}),
        "input_sha256": HASH, "input_bytes": integer(104857600, 1), "policy_sha256": HASH,
        "root_part_id": nullable(PART_ID), "part_ids": array(PART_ID),
        "complete": BOOL, "truncated": BOOL, "outcome": OUTCOME,
        "limits": array(ref("Limit"), 16), "reasons": array(text(128, "^[A-Za-z0-9_]+$"), 32),
    }),
    "DescriptorObject": obj({"representation": {"enum": ["parsed_message", "mime_part"]},
                             "sha256": HASH, "byte_length": integer(2097152, 1),
                             "bytes_base64": text(2796204, "^[A-Za-z0-9+/]*={0,2}$")}),
    "Bundle": obj({"descriptor_version": VERSION, "objects": array(ref("DescriptorObject"), 255)}),
    "ParserPolicy": obj({
        "descriptor_version": VERSION, "raw_input_bytes": integer(104857600, 1),
        "mime_depth": integer(20, 1), "mime_parts": integer(254, 1),
        "header_bytes": integer(65536, 1), "header_count": integer(128, 1),
        "header_value_bytes": integer(4096, 1), "metadata_bytes": integer(1048576, 4096),
        "retained_bytes": integer(2097152, 12288), "analysis_ms": integer(3600000, 1),
        "memory_bytes": integer(8589934592, 67108864),
    }),
}
SCHEMA = {"$schema": "https://json-schema.org/draft/2020-12/schema",
          "$id": "urn:phishkeen:descriptors:1.0.0", "$defs": DEFS, "$ref": "#/$defs/Bundle"}
