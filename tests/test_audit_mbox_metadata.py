import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from scripts.audit_mbox_metadata import build_audit, file_hash


def record(headers, body=b"PRIVATE BODY\n"):
    return b"From fixture@example.test Sat Jan 01 00:00:00 2024\n" + headers + b"\n\n" + body


class MetadataAuditTests(unittest.TestCase):
    def test_dates_traceability_privacy_and_preservation(self):
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "phishing-2024.txt"
            path.write_bytes(
                record(b"Subject: DON'T DELETE THIS MESSAGE -- FOLDER INTERNAL DATA")
                + record(b"Subject: PRIVATE SUBJECT\nFrom: private@example.test\nDate: Thu, 25 Jul 2030 00:00:00 +0800")
                + record(b"Date: nonsense\nMessage-ID: <secret-id>")
                + record(b"Date: \nMessage-ID:   ")
                + record(b"Date: Mon, 01 Jan 2024 00:00:00")
            )
            before = file_hash(path)
            result = build_audit([path])
            source = result["sources"][0]
            self.assertEqual(source["actual_email_records"], 4)
            self.assertEqual(source["internal_record_numbers"], [1])
            self.assertEqual(source["date_status_counts"], {
                "valid": 1, "missing": 1, "unparseable": 1, "outside_expected_year": 1})
            self.assertEqual(source["missing_message_ids"], 3)
            self.assertEqual(source["records"][0]["record_number"], 2)
            self.assertTrue(source["records"][-1]["timezone_assumed_utc"])
            self.assertEqual(file_hash(path), before)
            serialized = json.dumps(result)
            for secret in ["PRIVATE SUBJECT", "PRIVATE BODY", "private@example.test", "secret-id"]:
                self.assertNotIn(secret, serialized)

    def test_duplicates_across_files_and_no_payload_decoding(self):
        headers = (b"Message-ID: <same>\nSubject:  EXAMPLE   subject\n"
                   b"From: Name <sender@example.test>\nTo: recipient@example.test\n"
                   b"Date: Mon, 01 Jan 2024 00:00:00 +0000\n"
                   b"Content-Type: application/octet-stream\nContent-Transfer-Encoding: base64")
        with tempfile.TemporaryDirectory() as folder:
            first = Path(folder) / "phishing-2024.txt"
            second = Path(folder) / "phishing-2025.txt"
            first.write_bytes(record(headers) + record(headers, b"DIFFERENT BYTES\n"))
            second.write_bytes(record(headers).replace(
                b"From fixture@example.test Sat Jan 01 00:00:00 2024",
                b"From other@example.test Sun Jan 02 00:00:00 2025"))
            with patch("email.message.Message.get_payload", side_effect=AssertionError("Payload accessed")):
                result = build_audit([first, second])
            group = result["duplicate_message_id_groups"][0]
            self.assertTrue(group["across_collections"])
            self.assertEqual(group["record_count"], 3)
            classifications = [pair["classification"] for pair in group["pairs"]]
            self.assertEqual(classifications.count("identical_message_record_bytes_excluding_mbox_separator"), 1)
            self.assertEqual(classifications.count("shared_id_different_bytes"), 2)
            self.assertTrue(all(pair["metadata_matches"]["subject_sha256"] for pair in group["pairs"]))
            self.assertEqual(result["sources"][0]["duplicate_message_id_occurrences"], 1)

    def test_normalization_unknown_year_and_multiple_headers(self):
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "unknown.mbox"
            path.write_bytes(
                record(b"Message-ID: <a>\nSubject: =?utf-8?q?HELLO_world?=\nDate: Mon, 01 Jan 2024 00:00:00 +0000")
                + record(b"Message-ID: <a>\nMessage-ID: <b>\nSubject: hello   WORLD\nDate: Sun, 31 Dec 2023 19:00:00 -0500")
            )
            result = build_audit([path])
            self.assertIsNone(result["sources"][0]["expected_year"])
            pair = result["duplicate_message_id_groups"][0]["pairs"][0]
            self.assertTrue(pair["metadata_matches"]["subject_sha256"])
            self.assertTrue(pair["metadata_matches"]["date_utc"])
            self.assertEqual(result["sources"][0]["records"][1]["message_id_header_count"], 2)

    def test_every_date_header_is_inspected(self):
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "phishing-2025.txt"
            path.write_bytes(record(
                b"Date: Sun, 17 Aug 2025 23:24:14 -0300\n"
                b"Date: Mon, 18 Aug 2025 02:24:14 +0000\n"
                b"Date: Mon, 01 Jan 2024 00:00:00\n"
                b"Date: invalid private text\nDate: \n"
                b"Date: Mon, 01 Jan 2024 00:00:00"))
            result = build_audit([path])
            item = result["sources"][0]["records"][0]
            self.assertTrue(item["multiple_date_headers"])
            self.assertTrue(item["date_values_conflict"])
            self.assertTrue(item["date_instants_conflict"])
            self.assertEqual([d["header_index"] for d in item["date_headers"]], list(range(1, 7)))
            self.assertEqual([d["status"] for d in item["date_headers"]],
                             ["valid", "valid", "outside_expected_year", "unparseable",
                              "missing", "outside_expected_year"])
            self.assertEqual(item["date_headers"][0]["date_utc"], item["date_headers"][1]["date_utc"])
            self.assertTrue(item["date_headers"][2]["timezone_assumed_utc"])
            self.assertEqual(item["date_headers"][3]["parsed_date"], None)
            self.assertNotIn("invalid private text", json.dumps(result))
            path.write_bytes(record(b"Date: Mon, 18 Aug 2025 02:24:14 +0000\n"
                                    b"Date: Mon, 18 Aug 2025 02:24:14 +0000"))
            item = build_audit([path])["sources"][0]["records"][0]
            self.assertTrue(item["multiple_date_headers"])
            self.assertFalse(item["date_values_conflict"])
            self.assertFalse(item["date_instants_conflict"])

    def test_multiple_ids_agree_conflict_and_secondary_ids_are_grouped(self):
        with tempfile.TemporaryDirectory() as folder:
            first = Path(folder) / "phishing-2024.txt"
            second = Path(folder) / "phishing-2025.txt"
            first.write_bytes(record(b"Message-ID: <primary>\nMessage-ID: <secondary>")
                              + record(b"Message-ID: <equal>\nMessage-ID: <equal>")
                              + record(b"Message-ID: \nMessage-ID: <nonempty>"))
            second.write_bytes(record(b"Message-ID: <secondary>"))
            result = build_audit([first, second])
            items = result["sources"][0]["records"]
            self.assertTrue(all(r["multiple_message_id_headers"] for r in items))
            self.assertTrue(items[0]["message_id_values_conflict"])
            self.assertFalse(items[1]["message_id_values_conflict"])
            self.assertEqual(len(set(items[0]["message_id_header_sha256"])), 2)
            self.assertEqual(len(set(items[1]["message_id_header_sha256"])), 1)
            self.assertEqual(result["sources"][0]["missing_message_ids"], 0)
            self.assertTrue(items[2]["message_id_values_conflict"])
            self.assertIsNone(items[2]["message_id_header_sha256"][0])
            groups = result["duplicate_message_id_groups"]
            self.assertEqual(len(groups), 1)
            self.assertTrue(groups[0]["across_collections"])
            self.assertEqual(groups[0]["record_count"], 2)
            for secret in ["<primary>", "<secondary>", "<equal>", "<nonempty>"]:
                self.assertNotIn(secret, json.dumps(result))

    def test_missing_file_not_created_and_ambiguous_names_rejected(self):
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "missing.mbox"
            with self.assertRaises(FileNotFoundError):
                build_audit([path])
            self.assertFalse(path.exists())
            with self.assertRaises(ValueError):
                build_audit([path, path])


if __name__ == "__main__":
    unittest.main()
