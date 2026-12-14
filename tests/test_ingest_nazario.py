import json
import tempfile
import unittest
from email import policy
from email.parser import BytesParser
from pathlib import Path
from unittest.mock import patch

from scripts.audit_mbox_metadata import build_audit, file_hash
from scripts.ingest_nazario import clean, duplicate_report, extract_text, ingest, sha


def mbox(headers, body):
    return b"From synthetic@example.test Mon Jan 01 00:00:00 2024\n" + headers + b"\n\n" + body + b"\n"


class IngestionTests(unittest.TestCase):
    def test_mime_selection_and_attachment_not_decoded(self):
        raw = (b'Content-Type: multipart/mixed; boundary="outer"\n\n'
               b'--outer\nContent-Type: multipart/alternative; boundary="inner"\n\n'
               b'--inner\nContent-Type: text/plain; charset=utf-8\n\nSafe plain text\n'
               b'--inner\nContent-Type: text/html\n\n<p>Alternative</p>\n--inner--\n'
               b'--outer\nContent-Type: text/plain\nContent-Disposition: attachment; filename="danger.txt"\n'
               b'Content-Transfer-Encoding: base64\n\nRVZJTA==\n'
               b'--outer\nContent-Type: message/rfc822\n\nSubject: attached\n\nEVIL\n--outer--\n')
        message = BytesParser(policy=policy.default).parsebytes(raw)
        attachment = list(message.iter_parts())[1]
        with patch.object(attachment, "get_payload", side_effect=AssertionError("Attachment accessed")):
            body, flags, skipped, defects = extract_text(message)
        self.assertIn("Safe plain text", body)
        self.assertNotIn("Alternative", body)
        self.assertNotIn("EVIL", body)
        self.assertEqual(skipped["attachment_parts"], 1)
        self.assertEqual(skipped["attached_message_parts"], 1)

    def test_html_inert_conversion_and_charset_fallback(self):
        message = BytesParser(policy=policy.default).parsebytes(
            b'Content-Type: text/html; charset=invalid-codec\n\n'
            b'<p>Hello &amp; world</p><script>EVIL()</script><style>HIDDEN</style>'
            b'<img src="https://example.test/track"><a href="https://example.test">Link</a>\xff')
        body, flags, _, _ = extract_text(message)
        self.assertEqual(clean(body), "Hello & world Link \ufffd")
        self.assertIn("charset_fallback_utf8_replacement", flags)
        self.assertNotIn("example.test", body)

    def test_limits_and_empty_body_are_flagged(self):
        message = BytesParser(policy=policy.default).parsebytes(b"Content-Type: text/plain\n\nlong text")
        with patch("scripts.ingest_nazario.MAX_TEXT_BYTES", 2):
            body, flags, _, _ = extract_text(message)
        self.assertEqual(body, "")
        self.assertIn("text_part_over_limit", flags)
        self.assertIn("empty_body", flags)

    def test_provenance_labels_anomalies_and_reproducibility(self):
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "phishing-2024.txt"
            path.write_bytes(mbox(b"Subject: DON'T DELETE THIS MESSAGE -- FOLDER INTERNAL DATA", b"")
                             + mbox(b"Subject: Test\nMessage-ID: <original>\nDate: Thu, 25 Jul 2030 00:00:00 +0800", b"Body text")
                             + mbox(b"Subject: Missing", b"Another body"))
            audit = build_audit([path])
            manifest = {"sources": [{"source_file": path.name, "source_sha256": file_hash(path),
                                    "source_label": "phishing", "label_provenance": {
                                        "methodology": "collector manual classification",
                                        "independently_verified": False, "may_contain_errors": True}}]}
            before = path.read_bytes()
            first = ingest([path], manifest, audit)
            self.assertEqual(first, ingest([path], manifest, audit))
            intermediate, processed, summary = first
            self.assertEqual(len(processed), 2)
            self.assertEqual(processed[0]["record_number"], 2)
            self.assertEqual(intermediate[0]["original_message_ids"], ["<original>"])
            self.assertEqual(processed[0]["source_label"], "phishing")
            self.assertEqual(processed[0]["validation"]["decision"], None)
            self.assertEqual(processed[0]["audit_metadata"]["date_status"], "outside_expected_year")
            self.assertEqual(processed[1]["audit_metadata"]["date_status"], "missing")
            self.assertFalse(any(processed[1]["audit_metadata"]["message_id_header_sha256"]))
            self.assertNotIn("Body text", json.dumps(summary))
            self.assertEqual(path.read_bytes(), before)
            path.write_bytes(before + b"changed")
            with self.assertRaises(ValueError):
                ingest([path], manifest, audit)

    def test_duplicate_detection_independent_of_ids_no_deletion(self):
        body = " ".join(f"word{i}" for i in range(100))
        rows = []
        for number, (text, raw) in enumerate([(body, "same"), (body, "same"),
                                              (body + " extra", "other"), ("", "empty")]):
            rows.append({"record_id": str(number), "subject": "", "body": text,
                         "raw_message_sha256": raw,
                         "normalized_content_sha256": sha(text) if text else None})
        result = duplicate_report(rows)
        self.assertEqual(result["raw_message_sha256"][0]["record_ids"], ["0", "1"])
        self.assertEqual(len(result["normalized_content_sha256"]), 1)
        self.assertEqual(len(result["near_duplicate_candidates"]), 2)
        self.assertEqual(len(rows), 4)

    def test_unregistered_source_rejected(self):
        with self.assertRaises(ValueError):
            ingest([Path("unknown.txt")], {"sources": []}, {"schema_version": 2, "sources": []})


if __name__ == "__main__":
    unittest.main()
