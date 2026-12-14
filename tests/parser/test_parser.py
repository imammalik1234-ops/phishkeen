import base64
from dataclasses import replace
import hashlib
import unittest
from unittest.mock import patch

from phishkeen_parser.contracts import decode_bundle, encode_bundle
from phishkeen_parser.parser import parse_email, ParserStopped
from phishkeen_parser.policy import ParserPolicy
from samples import SIMPLE, multipart, nested


class ParserTests(unittest.TestCase):
    def parse(self, raw=SIMPLE, **changes):
        policy = replace(ParserPolicy(), **changes)
        message, parts = parse_email(raw, policy)
        decode_bundle(encode_bundle(message, parts), policy, input_sha256=hashlib.sha256(raw).hexdigest(),
                      input_bytes=len(raw))
        return message, parts

    def test_plain_message(self):
        message, parts = self.parse()
        self.assertEqual("completed", message["outcome"])
        self.assertEqual("plain_text", parts[0]["body_kind"])
        self.assertIsNone(parts[0]["declared"]["content_type"])
        self.assertEqual("text/plain", parts[0]["effective_content_type"])

    def test_repeated_ordered_headers_case_insensitive_occurrences(self):
        _, parts = self.parse(b"X-Test: one\r\nSubject: two\r\nx-test: three\r\n\r\nbody")
        headers = parts[0]["headers"]
        self.assertEqual(["X-Test", "Subject", "x-test"], [h["name"] for h in headers])
        self.assertEqual([0, 0, 1], [h["occurrence"] for h in headers])
        self.assertEqual(["part:root/h0", "part:root/h1", "part:root/h2"], [h["header_id"] for h in headers])

    def test_folded_raw_header_bytes_preserved_with_lf(self):
        _, parts = self.parse(b"Subject: first\n\tsecond\n\nbody")
        header = parts[0]["headers"][0]
        self.assertEqual(b" first\n\tsecond", base64.b64decode(header["raw_value_base64"]))
        self.assertIn("second", header["decoded_value"])

    def test_cr_only_lines_and_raw_folding(self):
        message, parts = self.parse(b"Subject: first\r\tsecond\r\rbody")
        self.assertTrue(message["complete"])
        self.assertEqual(b" first\r\tsecond", base64.b64decode(parts[0]["headers"][0]["raw_value_base64"]))

    def test_empty_multipart_is_partial(self):
        message, parts = self.parse(b"Content-Type: multipart/mixed; boundary=b\r\n\r\n--b--\r\n")
        self.assertEqual("partial", message["outcome"])
        self.assertIn("empty_multipart", parts[0]["defects"])

    def test_encoded_header_has_separate_raw_and_decoded_values(self):
        _, parts = self.parse(b"Subject: =?UTF-8?B?Y2Fmw6k=?=\r\n\r\nbody")
        header = parts[0]["headers"][0]
        self.assertEqual("caf\u00e9", header["decoded_value"])
        self.assertIn(b"=?UTF-8?", base64.b64decode(header["raw_value_base64"]))

    def test_mixed_and_alternative(self):
        alternative = multipart([b"Content-Type: text/plain\r\n\r\nplain",
                                 b"Content-Type: text/html\r\n\r\n<script>inert</script>"],
                                subtype="alternative", boundary="a")
        message, parts = self.parse(multipart([alternative, SIMPLE]))
        self.assertTrue(message["complete"])
        self.assertEqual([[], [0], [0, 0], [0, 1], [1]], [p["path"] for p in parts])
        self.assertEqual("html", parts[3]["body_kind"])

    def test_attachment_metadata_without_decoding(self):
        raw = multipart([b"Content-Type: application/octet-stream\r\n"
                         b"Content-Disposition: attachment; filename=example.bin\r\n"
                         b"Content-Transfer-Encoding: base64\r\n\r\n%%%INVALID%%%"])
        with patch("email.message.Message.get_payload", side_effect=AssertionError("payload accessed")):
            message, parts = self.parse(raw)
        self.assertTrue(message["complete"])
        self.assertEqual("attachment", parts[1]["body_kind"])
        self.assertEqual("example.bin", parts[1]["declared"]["filename"])
        self.assertEqual("base64", parts[1]["declared"]["transfer_encoding"])

    def test_embedded_message_relationships(self):
        message, parts = self.parse(b"Content-Type: message/rfc822\r\n\r\n" + SIMPLE)
        self.assertTrue(message["complete"])
        self.assertEqual("embedded_message", parts[0]["body_kind"])
        self.assertEqual("part:root", parts[1]["parent_part_id"])

    def test_multipart_digest_uses_message_default_for_children(self):
        _, parts = self.parse(multipart([b"\r\n" + SIMPLE], subtype="digest"))
        self.assertEqual("embedded_message", parts[1]["body_kind"])
        self.assertEqual([0, 0], parts[2]["path"])

    def test_missing_close_boundary_retains_partial_inventory(self):
        message, parts = self.parse(multipart([SIMPLE], close=False))
        self.assertEqual("partial", message["outcome"])
        self.assertEqual(2, len(parts))
        self.assertIn("missing_close_boundary", parts[0]["defects"])
        self.assertFalse(message["truncated"])

    def test_missing_start_boundary(self):
        message, parts = self.parse(b"Content-Type: multipart/mixed; boundary=b\r\n\r\nbody")
        self.assertEqual("partial", message["outcome"])
        self.assertIn("missing_start_boundary", parts[0]["defects"])

    def test_missing_or_invalid_declared_boundary(self):
        for suffix in (b"", b"; boundary=" + b"b" * 71):
            message, parts = self.parse(b"Content-Type: multipart/mixed" + suffix + b"\r\n\r\nbody")
            self.assertEqual("partial", message["outcome"])
            self.assertIn("missing_or_invalid_boundary", parts[0]["defects"])

    def test_missing_separator_is_explicit_partial(self):
        message, _ = self.parse(b"not an RFC header\nplain text")
        self.assertEqual("partial", message["outcome"])

    def test_ambiguous_structural_headers_prevent_descent(self):
        raw = b"Content-Type: multipart/mixed; boundary=b\r\nContent-Type: text/plain\r\n\r\n--b--\r\n"
        message, parts = self.parse(raw)
        self.assertEqual("partial", message["outcome"])
        self.assertEqual(1, len(parts))
        self.assertIn("ambiguous_content_type", parts[0]["defects"])

    def test_unsupported_encoded_container_is_not_decoded(self):
        raw = b"Content-Type: message/rfc822\r\nContent-Transfer-Encoding: base64\r\n\r\n" + SIMPLE
        message, parts = self.parse(raw)
        self.assertEqual("unsupported", message["outcome"])
        self.assertEqual(1, len(parts))

    def test_unsupported_message_subtype(self):
        message, _ = self.parse(b"Content-Type: message/unknown\r\n\r\ninert")
        self.assertEqual("unsupported", message["outcome"])

    def test_depth_guard_before_constructing_deep_children(self):
        message, parts = self.parse(nested(50), mime_depth=3)
        self.assertEqual("limit_exceeded", message["outcome"])
        self.assertEqual(4, len(parts))
        self.assertEqual(3, max(len(p["path"]) for p in parts))
        self.assertIn("mime_depth", [item["name"] for item in message["limits"]])

    def test_part_guard_stops_wide_message_before_parsing_all_headers(self):
        from phishkeen_parser import parser
        calls = []
        real_parser = parser.BytesHeaderParser

        def counted(*args, **kwargs):
            calls.append(1)
            return real_parser(*args, **kwargs)

        with patch.object(parser, "BytesHeaderParser", side_effect=counted):
            message, parts = self.parse(multipart([SIMPLE] * 1000), mime_parts=4)
        self.assertEqual("limit_exceeded", message["outcome"])
        self.assertEqual(4, len(parts))
        self.assertLess(len(calls), 20)

    def test_oversized_header_block_and_value(self):
        for changes in ({"header_bytes": 32}, {"header_value_bytes": 16}):
            message, parts = self.parse(b"Subject: " + b"x" * 1000 + b"\r\n\r\nbody", **changes)
            self.assertEqual("limit_exceeded", message["outcome"])
            self.assertFalse(parts[0]["headers_complete"])

    def test_header_count_limit(self):
        message, parts = self.parse(b"X-A: a\r\nX-B: b\r\nX-C: c\r\n\r\nbody", header_count=2)
        self.assertEqual("limit_exceeded", message["outcome"])
        self.assertEqual(2, len(parts[0]["headers"]))

    def test_cumulative_metadata_limit(self):
        message, _ = self.parse(multipart([SIMPLE] * 100), metadata_bytes=4096, retained_bytes=12288)
        self.assertEqual("limit_exceeded", message["outcome"])
        self.assertIn("metadata_bytes", [item["name"] for item in message["limits"]])

    def test_actual_input_limit(self):
        with self.assertRaisesRegex(ValueError, "INPUT_LIMIT"):
            parse_email(SIMPLE, replace(ParserPolicy(), raw_input_bytes=1))

    def test_cancellation_and_cooperative_deadline(self):
        with self.assertRaisesRegex(ParserStopped, "PARSER_CANCELLED"):
            parse_email(SIMPLE, ParserPolicy(), cancelled=lambda: True)
        ticks = iter([0, 6])
        with self.assertRaisesRegex(ParserStopped, "PARSER_TIMEOUT"):
            parse_email(SIMPLE, ParserPolicy(), clock=lambda: next(ticks))

    def test_empty_and_nonbinary_input(self):
        for raw in (b"", "text"):
            with self.subTest(raw=raw), self.assertRaises(ValueError):
                parse_email(raw, ParserPolicy())

    def test_deterministic_malformed_header_corpus_never_claims_safety(self):
        cases = [b"Content-Type: \r\n", b"Content-Type: multipart/; boundary=b\r\n",
                 b"Content-Disposition: attachment; filename*=utf-8''bad%FF\r\n",
                 b"Subject: =?unknown?B?@@@@?=\r\n", b"\tbad continuation\r\n",
                 b"Content-Type: text/html; charset=\"unterminated\r\n"]
        for header in cases:
            with self.subTest(header=header):
                message, _ = self.parse(header + b"\r\nINERT")
                self.assertNotIn("assessment", message)
