import io
import unittest
import zipfile

from phishkeen_analysis import ANALYZERS, RULES, admission_rules, finding
from phishkeen_analysis.attachments import inspect as attachment
from phishkeen_analysis.identity import inspect as identity
from phishkeen_analysis.urls import extract, inspect_url, link_rules
from phishkeen_contracts.validation import validate


def headers(**values):
    return [{"name": name.replace("_", "-"), "decoded_value": value} for name, value in values.items()]


class StaticEngines(unittest.TestCase):
    def test_closed_catalog_produces_valid_worker_findings(self):
        for rule, (engine, concern, _) in RULES.items():
            value = finding(rule, "input") | {"candidate_id": "finding_0"}
            validate("WorkerFinding", value)
            self.assertEqual(admission_rules()[rule], (ANALYZERS[engine]["id"], "1.0.0"))

    def test_url_authority_and_userinfo(self):
        host, rules = inspect_url("http://trusted.example@127.0.0.1:8080/login")
        self.assertEqual(host, "127.0.0.1")
        self.assertEqual(set(rules), {"url.userinfo", "url.ip_literal", "url.cleartext"})

    def test_url_rejects_ambiguous_or_invalid_authorities(self):
        for value in ("https://good.example\\@bad.example/", "https://x:99999", "https://[::1", "https://x\n/path",
                      "https://%65xample.test", "//example.test", "javascript:alert(1)", "https://x:0", "https://"):
            with self.subTest(value=value), self.assertRaises(ValueError):
                inspect_url(value)

    def test_unicode_domain_is_observation_not_malicious_verdict(self):
        host, rules = inspect_url("https://bücher.example/")
        self.assertEqual(host, "xn--bcher-kva.example")
        self.assertEqual(rules, ["url.idn"])

    def test_link_mismatch_uses_hosts_not_substring(self):
        _, rules = link_rules("https://bank.example.attacker.test/", "https://bank.example/")
        self.assertIn("url.display_mismatch", rules)
        self.assertNotIn("url.display_mismatch", link_rules("https://bank.example/path", "https://bank.example/other")[1])

    def test_inert_html_link_and_form_extraction(self):
        links, truncated = extract('<a href="https://bad.example/?a=1&amp;b=2">https://good.example/</a><form action="javascript:x">', html=True)
        self.assertIn(["https://bad.example/?a=1&b=2", "https://good.example/"], links)
        self.assertEqual(link_rules("javascript:x")[1], ["url.active_scheme"])
        self.assertFalse(truncated)

    def test_extraction_reports_limit(self):
        links, truncated = extract(" ".join(f"https://x{i}.example/" for i in range(100)), maximum=4)
        self.assertEqual(len(links), 4)
        self.assertTrue(truncated)

    def test_sender_display_address_and_reply_disagreement(self):
        rules, gaps = identity(headers(From='"ceo@trusted.example" <sender@other.example>', Reply_To="reply@third.example"))
        self.assertEqual(set(rules), {"identity.display_address", "identity.reply_domain"})
        self.assertEqual(gaps, [])

    def test_sender_ambiguity_and_untrusted_authentication_claims(self):
        rules, gaps = identity(headers(From="invalid", Authentication_Results="dkim=pass; spf=pass"))
        self.assertEqual(rules, [])
        self.assertTrue(gaps)
        self.assertEqual(identity([]), ([], ["sender_header_missing_or_ambiguous"]))

    def test_matching_sender_and_reply_is_not_a_safety_verdict(self):
        self.assertEqual(identity(headers(From="Alice <alice@example.test>", Reply_To="bob@example.test")), ([], []))

    def test_executable_double_extension_and_signature(self):
        rules, gaps = attachment(b"MZharmless synthetic header", "invoice.pdf.exe", "application/pdf")
        self.assertIn("attachment.executable", rules)
        self.assertIn("attachment.double_extension", rules)
        self.assertIn("attachment_format_not_inspected", gaps)

    def test_zip_paths_macros_and_expansion_without_extracting(self):
        stream = io.BytesIO()
        with zipfile.ZipFile(stream, "w", compression=zipfile.ZIP_DEFLATED) as archive:
            archive.writestr("../../outside", "inert")
            archive.writestr("word/vbaProject.bin", b"0" * 100000)
        rules, gaps = attachment(stream.getvalue(), "document.docm", "application/vnd.ms-word.document.macroEnabled.12")
        self.assertIn("attachment.archive_path", rules)
        self.assertIn("attachment.archive_expansion", rules)
        self.assertIn("attachment.macro", rules)
        self.assertNotIn("attachment.type_mismatch", rules)
        self.assertIn("archive_member_contents_not_inspected", gaps)

    def test_archive_member_cap_is_explicit(self):
        stream = io.BytesIO()
        with zipfile.ZipFile(stream, "w") as archive:
            for i in range(257):
                archive.writestr(str(i), b"")
        self.assertIn("archive_member_limit", attachment(stream.getvalue(), "x.zip", "application/zip")[1])

    def test_malformed_archive_is_not_completed_inspection(self):
        self.assertIn("invalid_archive_directory", attachment(b"PK\x03\x04invalid", "x.zip", "application/zip")[1])

    def test_pdf_observations_explicitly_exclude_semantic_detection(self):
        rules, gaps = attachment(b"%PDF-1.7\n/OpenAction /JavaScript (inert)", "x.pdf", "image/png")
        self.assertIn("attachment.pdf_actions", rules)
        self.assertIn("attachment.type_mismatch", rules)
        self.assertIn("pdf_semantics_and_streams_not_inspected", gaps)


if __name__ == "__main__":
    unittest.main()
