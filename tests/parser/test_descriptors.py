import base64
import copy
from dataclasses import replace
import hashlib
import json
from pathlib import Path
import unittest

from jsonschema import Draft202012Validator
from phishkeen_contracts.validation import ContractError
from phishkeen_parser.contracts import decode_bundle, encode_bundle, validate
from phishkeen_parser.parser import parse_email
from phishkeen_parser.policy import ParserPolicy
from phishkeen_parser.schema import SCHEMA
from samples import SIMPLE, multipart


class DescriptorTests(unittest.TestCase):
    def setUp(self):
        self.policy = ParserPolicy()
        self.raw = multipart([SIMPLE])
        self.message, self.parts = parse_email(self.raw, self.policy)

    def decode(self, message=None, parts=None, raw=None, policy=None):
        return decode_bundle(raw if raw is not None else encode_bundle(message or self.message,
                                                                       self.parts if parts is None else parts),
                             policy or self.policy, input_sha256=hashlib.sha256(self.raw).hexdigest(),
                             input_bytes=len(self.raw))

    def test_generated_schema_is_valid_and_checked_in(self):
        Draft202012Validator.check_schema(SCHEMA)
        path = Path(__file__).resolve().parents[2] / "docs/contracts/descriptors/v1/descriptors.schema.json"
        self.assertEqual(SCHEMA, json.loads(path.read_text(encoding="utf-8")))
        validate("ParserPolicy", self.policy.to_dict())

    def test_roundtrip_deterministic_canonical_bytes_and_hashes(self):
        first = encode_bundle(self.message, self.parts)
        self.assertEqual(first, encode_bundle(*parse_email(self.raw, self.policy)))
        message, parts, materials = self.decode(raw=first)
        self.assertEqual(self.message, message)
        self.assertEqual(self.parts, parts)
        self.assertEqual(3, len(materials))

    def test_explicit_version_and_closed_fields(self):
        for field, value in (("descriptor_version", "2.0.0"), ("storage_path", "/tmp/unauthorized"),
                             ("risk_score", 99)):
            message = copy.deepcopy(self.message)
            message[field] = value
            with self.subTest(field=field), self.assertRaises(ContractError):
                self.decode(message=message)

    def test_incorrect_claimed_hash(self):
        bundle = json.loads(encode_bundle(self.message, self.parts))
        bundle["objects"][1]["sha256"] = "0" * 64
        with self.assertRaisesRegex(ContractError, "OBJECT_DIGEST"):
            self.decode(raw=json.dumps(bundle).encode())

    def test_incorrect_claimed_length(self):
        bundle = json.loads(encode_bundle(self.message, self.parts))
        bundle["objects"][1]["byte_length"] += 1
        with self.assertRaises(ContractError):
            self.decode(raw=json.dumps(bundle).encode())

    def test_incorrect_input_identity_and_policy(self):
        for key in ("input_sha256", "policy_sha256"):
            message = copy.deepcopy(self.message)
            message[key] = "0" * 64
            with self.subTest(key=key), self.assertRaises(ContractError):
                self.decode(message=message)

    def test_invalid_parent_path_or_child_references(self):
        for field, value in (("parent_part_id", "part:9"), ("path", [5]),
                             ("part_id", "part:5"), ("child_part_ids", ["part:9"])):
            parts = copy.deepcopy(self.parts)
            parts[1][field] = value
            with self.subTest(field=field), self.assertRaises(ContractError):
                self.decode(parts=parts)

    def test_duplicate_part_identity(self):
        parts = copy.deepcopy(self.parts)
        parts[1] = copy.deepcopy(parts[0])
        with self.assertRaises(ContractError):
            self.decode(parts=parts)

    def test_missing_inventory_member(self):
        with self.assertRaises(ContractError):
            self.decode(parts=self.parts[:1])

    def test_header_occurrence_and_identity(self):
        for field, value in (("occurrence", 1), ("index", 1), ("header_id", "wrong")):
            parts = copy.deepcopy(self.parts)
            parts[1]["headers"][0][field] = value
            with self.subTest(field=field), self.assertRaises(ContractError):
                self.decode(parts=parts)

    def test_header_base64_and_value_budget(self):
        for value in ("?", "AB==", base64.b64encode(b"a" * 3000).decode()):
            parts = copy.deepcopy(self.parts)
            parts[1]["headers"][0]["raw_value_base64"] = value
            with self.subTest(length=len(value)), self.assertRaises(ContractError):
                self.decode(parts=parts)

    def test_worker_cannot_choose_authoritative_trust_or_identifiers(self):
        for field, value in (("trust", "application_verified_bytes"),
                             ("object_id", "obj_00000000-0000-4000-8000-000000000001")):
            parts = copy.deepcopy(self.parts)
            parts[0][field] = value
            with self.subTest(field=field), self.assertRaisesRegex(ContractError, "DESCRIPTOR_SCHEMA"):
                self.decode(parts=parts)

    def test_completed_cannot_hide_part_defect_or_truncation(self):
        for field, value in (("defects", ["missing_close_boundary"]), ("truncated", True),
                             ("headers_complete", False)):
            parts = copy.deepcopy(self.parts)
            parts[0][field] = value
            with self.subTest(field=field), self.assertRaises(ContractError):
                self.decode(parts=parts)

    def test_limit_outcome_requires_limits(self):
        message = copy.deepcopy(self.message)
        message.update(complete=False, outcome="limit_exceeded", reasons=["mime_parts_limit"])
        with self.assertRaisesRegex(ContractError, "PARSER_LIMITS"):
            self.decode(message=message)

    def test_noncanonical_descriptor_rejected_after_valid_hash(self):
        bundle = json.loads(encode_bundle(self.message, self.parts))
        raw = json.dumps(self.message, indent=2).encode()
        bundle["objects"][0].update(bytes_base64=base64.b64encode(raw).decode(), byte_length=len(raw),
                                     sha256=hashlib.sha256(raw).hexdigest())
        with self.assertRaisesRegex(ContractError, "DESCRIPTOR_CANONICAL"):
            self.decode(raw=json.dumps(bundle).encode())

    def test_duplicate_json_keys_and_excessive_depth(self):
        for raw in (b'{"descriptor_version":"1.0.0","descriptor_version":"1.0.0","objects":[]}',
                    b"[" * 20 + b"]" * 20):
            with self.subTest(raw=raw[:40]), self.assertRaises(ContractError):
                self.decode(raw=raw)

    def test_oversized_transport_rejected_before_decoding(self):
        with self.assertRaisesRegex(ContractError, "PARSER_OUTPUT_LIMIT"):
            self.decode(raw=b" " * (self.policy.transport_bytes + 1))

    def test_wrong_object_order(self):
        bundle = json.loads(encode_bundle(self.message, self.parts))
        bundle["objects"].reverse()
        with self.assertRaises(ContractError):
            self.decode(raw=json.dumps(bundle).encode())

    def test_policy_refuses_incompatible_or_unbounded_configuration(self):
        for changes in ({"descriptor_version": "2.0.0"}, {"mime_depth": 21}, {"mime_parts": 255},
                        {"raw_input_bytes": True}, {"memory_bytes": 1}, {"retained_bytes": 100}):
            with self.subTest(changes=changes), self.assertRaises(ValueError):
                replace(self.policy, **changes)

    def test_forged_limit_maximum_rejected(self):
        message, parts = parse_email(self.raw, replace(self.policy, mime_parts=1))
        message["policy_sha256"] = self.policy.sha256
        message["limits"][0]["maximum"] = 999
        with self.assertRaisesRegex(ContractError, "PARSER_LIMIT_POLICY"):
            self.decode(message=message, parts=parts)

    def test_completed_cannot_hide_header_decode_defect(self):
        parts = copy.deepcopy(self.parts)
        parts[0]["headers"][0]["decode_defects"] = ["invalid_encoding"]
        with self.assertRaisesRegex(ContractError, "MIME_COMPLETENESS"):
            self.decode(parts=parts)

    def test_body_length_cannot_exceed_original(self):
        parts = copy.deepcopy(self.parts)
        parts[0]["encoded_body_bytes"] = len(self.raw) + 1
        with self.assertRaisesRegex(ContractError, "MIME_BODY_LENGTH"):
            self.decode(parts=parts)

    def test_preorder_required_even_when_every_parent_exists(self):
        raw = multipart([multipart([SIMPLE], boundary="inner"), SIMPLE])
        message, parts = parse_email(raw, self.policy)
        parts[2], parts[3] = parts[3], parts[2]
        message["part_ids"] = [p["part_id"] for p in parts]
        with self.assertRaisesRegex(ContractError, "MIME_ORDER"):
            decode_bundle(encode_bundle(message, parts), self.policy,
                          input_sha256=hashlib.sha256(raw).hexdigest(), input_bytes=len(raw))
