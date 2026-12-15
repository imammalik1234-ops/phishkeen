import base64
import copy
import hashlib
import io
import struct
import tempfile
import unittest

from PIL import Image
import zxingcpp

from phishkeen_analysis.pipeline import Pipeline, transfer
from phishkeen_analysis.qr import decode as decode_qr
from phishkeen_analysis.supervisor import run_analysis
from phishkeen_analysis.transport import decode, encode
from phishkeen_contracts.validation import ContractError, identifier
from phishkeen_input import InputLimits, InputStore
from phishkeen_parser.policy import ParserPolicy


def qr_image(payload=b"https://qr.example/"):
    code = zxingcpp.create_barcode(payload, zxingcpp.BarcodeFormat.QRCode)
    pixels = memoryview(zxingcpp.write_barcode_to_image(code, scale=3))
    image = Image.frombytes("L", (pixels.shape[1], pixels.shape[0]), pixels.tobytes())
    output = io.BytesIO()
    image.save(output, format="PNG")
    return output.getvalue()


class PipelineTests(unittest.TestCase):
    def setUp(self):
        self.policy = ParserPolicy(analysis_ms=15000)

    def admitted(self, raw, value=None):
        value = value or Pipeline(raw, self.policy).run()
        return decode(encode(value), self.policy, input_sha256=hashlib.sha256(raw).hexdigest(), input_bytes=len(raw))

    def test_real_qr_payload_and_raster_material(self):
        raster, payloads, gap = decode_qr(qr_image())
        self.assertTrue(raster.startswith(b"PK-GRAY1\0"))
        width, height = struct.unpack("!II", raster[9:17])
        self.assertEqual(len(raster), 17 + width * height)
        self.assertEqual(payloads, [b"https://qr.example/"])
        self.assertIsNone(gap)

    def test_rotated_qr_is_decoded_without_navigation(self):
        image = Image.open(io.BytesIO(qr_image()))
        output = io.BytesIO()
        image.rotate(90, expand=True).save(output, format="PNG")
        self.assertEqual(decode_qr(output.getvalue())[1], [b"https://qr.example/"])

    def test_pixel_limit_and_invalid_image_are_explicit(self):
        output = io.BytesIO()
        Image.new("L", (513, 512)).save(output, format="PNG")
        self.assertEqual(decode_qr(output.getvalue())[2], "image_pixel_limit")
        self.assertEqual(decode_qr(b"not an image")[2], "image_decode_failed")

    def test_transfer_decoder_is_strict_and_bounded(self):
        self.assertEqual(transfer(b"aGVsbG8=\r\n", "base64"), b"hello")
        self.assertEqual(transfer(b"hello=20world", "quoted-printable"), b"hello world")
        for raw, encoding in ((b"%%%", "base64"), (b"a=XX", "quoted-printable"), (b"x", "x-uuencode"), (b"x" * 65537, None)):
            with self.assertRaises(ValueError):
                transfer(raw, encoding)

    def test_url_and_identity_materialized_evidence(self):
        raw = b'From: "boss@trusted.example" <x@other.example>\r\nContent-Type: text/html; charset=utf-8\r\n\r\n<a href="http://evil.example/">https://trusted.example/</a>'
        message, parts, materials, nodes, findings, coverage = self.admitted(raw)
        self.assertTrue(message["complete"])
        representations = {node[0]["representation"] for node in nodes}
        self.assertTrue({"decoded_bytes", "decoded_text", "extracted_url", "normalized_domain"} <= representations)
        self.assertTrue({"url.cleartext", "url.display_mismatch", "identity.display_address"} <= {f["rule_id"] for f in findings})
        self.assertTrue(all(c["outcome"] == "completed" for c in coverage))

    def test_qr_to_url_provenance_is_preserved(self):
        raw = b"From: a@example.test\r\nContent-Type: image/png\r\nContent-Transfer-Encoding: base64\r\n\r\n" + base64.b64encode(qr_image(b"http://127.0.0.1/"))
        _, _, _, nodes, findings, coverage = self.admitted(raw)
        by_id = {node["candidate_id"]: node for node, _ in nodes}
        url = next(node for node, _ in nodes if node["representation"] == "extracted_url")
        self.assertEqual(by_id[url["parent_candidate"]]["representation"], "qr_payload")
        self.assertIn("url.ip_literal", {f["rule_id"] for f in findings})

    def test_large_body_is_not_silently_truncated(self):
        raw = b"From: a@example.test\r\n\r\n" + b"x" * 65537
        *_, coverage = self.admitted(raw)
        self.assertEqual(next(c for c in coverage if c["analyzer"]["id"] == "static_url")["reason_code"], "encoded_part_limit")

    def test_unknown_charset_is_not_selected_as_python_codec(self):
        raw = b"From: a@example.test\r\nContent-Type: text/plain; charset=unicode_escape\r\n\r\nhttps://x.test/"
        *_, coverage = self.admitted(raw)
        self.assertIn("charset_unsupported", {c["reason_code"] for c in coverage})

    def test_untrusted_rule_provenance_parent_or_coverage_is_rejected(self):
        raw = b"From: a@example.test\r\n\r\nhttp://127.0.0.1/"
        original = Pipeline(raw, self.policy).run()
        for kind in ("rule", "parent", "trust", "coverage", "digest"):
            value = copy.deepcopy(original)
            if kind == "rule": value["findings"][0]["rule_id"] = "worker.safe"
            if kind == "parent": value["nodes"][0]["parent_candidate"] = "analysis_999"
            if kind == "trust": value["findings"][0]["concern"] = "high"
            if kind == "coverage": value["coverage"].pop()
            if kind == "digest": value["message"]["input_sha256"] = "0" * 64
            with self.subTest(kind=kind), self.assertRaises(ContractError):
                self.admitted(raw, value)

    def test_actual_limited_subprocess_produces_valid_analysis(self):
        raw = b"From: a@example.test\r\n\r\nhttp://127.0.0.1/"
        with tempfile.TemporaryDirectory(dir="/tmp") as directory:
            with InputStore(InputLimits(self.policy.raw_input_bytes, 65536, 1000, 120000, 1, self.policy.raw_input_bytes), parent=directory) as store:
                with store.receive(io.BytesIO(raw), investigation_id=identifier("investigation"), run_id=identifier("run")) as admitted:
                    output = run_analysis(admitted, self.policy, parent=directory)
                    self.assertTrue(decode(output, self.policy, input_sha256=hashlib.sha256(raw).hexdigest(), input_bytes=len(raw))[4])

    def test_actual_limited_child_decodes_native_qr(self):
        raw = b"From: fixture@example.test\r\nContent-Type: image/png\r\nContent-Transfer-Encoding: base64\r\n\r\n" + base64.b64encode(qr_image(b"http://127.0.0.1/"))
        with tempfile.TemporaryDirectory(dir="/tmp") as directory:
            limits = InputLimits(self.policy.raw_input_bytes, 65536, 1000, 120000, 1, self.policy.raw_input_bytes)
            with InputStore(limits, parent=directory) as store:
                with store.receive(io.BytesIO(raw), investigation_id=identifier("investigation"), run_id=identifier("run")) as admitted:
                    result = decode(run_analysis(admitted, self.policy, parent=directory), self.policy,
                        input_sha256=hashlib.sha256(raw).hexdigest(), input_bytes=len(raw))
                    self.assertIn("qr_payload", {node["representation"] for node, _ in result[3]})
                    self.assertIn("url.ip_literal", {f["rule_id"] for f in result[4]})

    def test_active_qr_scheme_is_an_indicator_not_executed(self):
        raw = b"From: fixture@example.test\r\nContent-Type: image/png\r\nContent-Transfer-Encoding: base64\r\n\r\n" + base64.b64encode(qr_image(b"javascript:alert(1)"))
        *_, findings, coverage = self.admitted(raw)
        self.assertIn("url.active_scheme", {f["rule_id"] for f in findings})

    def test_non_utf8_qr_payload_produces_explicit_gap(self):
        raw = b"From: fixture@example.test\r\nContent-Type: image/png\r\nContent-Transfer-Encoding: base64\r\n\r\n" + base64.b64encode(qr_image(b"\xff\xfe"))
        *_, coverage = self.admitted(raw)
        self.assertIn("qr_text_encoding_unsupported", {c["reason_code"] for c in coverage})

    def test_animated_png_is_not_silently_inspected_as_one_frame(self):
        stream = io.BytesIO()
        Image.new("RGB", (16, 16), "white").save(stream, format="PNG", save_all=True,
            append_images=[Image.new("RGB", (16, 16), "black")], duration=100, loop=0)
        self.assertEqual(decode_qr(stream.getvalue())[2], "animated_image_unsupported")

    def test_cumulative_object_budget_preserves_valid_partial_bundle(self):
        raw = (b"From: fixture@example.test\r\nContent-Type: multipart/mixed; boundary=x\r\n\r\n"
               + b"--x\r\nContent-Type: text/plain\r\n\r\nhello\r\n" * 60 + b"--x--\r\n")
        *_, nodes, findings, coverage = self.admitted(raw)
        self.assertLessEqual(len(nodes), 96)
        self.assertIn("static_output_limit", {c["reason_code"] for c in coverage})

    def test_oversized_url_is_not_truncated_into_a_valid_url(self):
        raw = b"From: fixture@example.test\r\n\r\nhttps://example.test/" + b"x" * 5000
        *_, nodes, findings, coverage = self.admitted(raw)
        self.assertNotIn("extracted_url", {node["representation"] for node, _ in nodes})
        self.assertIn("url_count_limit", {c["reason_code"] for c in coverage})


if __name__ == "__main__":
    unittest.main()
