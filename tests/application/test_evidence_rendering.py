import unittest

from phishkeen_app.ui import evidence_preview


class EvidenceRenderingTests(unittest.TestCase):
    def test_html_and_url_text_are_escaped_without_active_links(self):
        for kind in ("decoded_text", "extracted_url", "qr_payload", "normalized_domain"):
            rendered = evidence_preview(kind, b'<script>alert(1)</script><img src="https://remote.invalid/">')
            self.assertNotIn("<script>", rendered)
            self.assertNotIn("<img", rendered)
            self.assertNotIn("href=", rendered)
            self.assertIn("&lt;script&gt;", rendered)

    def test_binary_content_is_metadata_only(self):
        for kind in ("decoded_bytes", "raster_image"):
            rendered = evidence_preview(kind, b'\x00<script>opaque</script>')
            self.assertIn("Binary evidence retained", rendered)
            self.assertNotIn("opaque", rendered)
            self.assertNotIn("<img", rendered)

    def test_display_controls_and_preview_limit_are_visible(self):
        rendered = evidence_preview("decoded_text", ("\u202e" + "x" * 9000).encode())
        self.assertIn("\\u202e", rendered)
        self.assertNotIn("\u202e", rendered)
        self.assertIn("Preview limited", rendered)
        self.assertLess(len(rendered), 8500)

    def test_invalid_utf8_is_not_silently_replaced(self):
        self.assertIn("not valid UTF-8", evidence_preview("qr_payload", b"\xff"))

    def test_historical_json_descriptor_remains_readable(self):
        rendered = evidence_preview("mime_part", b'{"filename":"<img src=x>"}')
        self.assertIn("Inert descriptor text", rendered)
        self.assertIn("&lt;img src=x&gt;", rendered)


if __name__ == "__main__":
    unittest.main()
