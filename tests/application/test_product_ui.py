"""Presentation boundaries with attacker-controlled metadata and real filtering."""
import unittest
from types import SimpleNamespace
from unittest.mock import Mock
from phishkeen_app.ui import document, listings, UI, escape, timestamp


class ProductUITests(unittest.TestCase):
    def test_visible_controls_and_timestamp_timezone_are_unambiguous(self):
        self.assertEqual(escape('trusted\u202etxt'), 'trusted\\u202etxt')
        self.assertIn('01 Jan 2026 · 00:00 UTC', timestamp('2026-01-01T08:00:00+08:00'))

    def test_pairing_has_separate_shell_without_authenticated_navigation(self):
        page = document('Connect browser', '<form></form>', 'nonce', pairing=True)
        self.assertNotIn('aria-label="Main"', page)
        self.assertIn('SECURE CONNECTION', page)
        self.assertIn('name="csrf" content="nonce"', page)

    def test_signal_summary_does_not_silently_replace_invalid_text(self):
        store = Mock()
        store.read_object.return_value = b'\xffhttps://example.invalid'
        ui = UI(SimpleNamespace(store=store))
        ui.descriptors = Mock(return_value=[])
        report = {'findings': [], 'coverage': [], 'graph': {'evidence': [{'representation': 'extracted_url', 'object_id': 'object', 'id': 'evidence'}]}}
        page = ui.metadata(report, 'run')
        self.assertIn('not valid UTF-8', page)
        self.assertNotIn('\ufffd', page)
        self.assertNotIn('href="https:', page)

    def test_metadata_is_inert_and_does_not_claim_sender_authentication(self):
        ui = UI(SimpleNamespace(store=Mock()))
        ui.descriptors = Mock(return_value=[({}, {'headers': [{'name': 'Subject', 'decoded_value': '<img src="https://evil.test/x" onerror="alert(1)">'}, {'name': 'From', 'decoded_value': 'attacker@example.test'}]})])
        report = {'findings': [], 'coverage': [], 'graph': {'evidence': []}}
        page = ui.metadata(report, 'run_placeholder')
        self.assertIn('&lt;img', page)
        self.assertNotIn('<img', page)
        self.assertNotIn('href="https:', page)
        self.assertIn('They do not verify the sender', page)
        self.assertIn('not included in this historical snapshot', page)

    def test_history_filters_sort_and_pagination_are_based_on_retained_records(self):
        store = Mock()
        store.history.return_value = [{'id': f'inv_{n:04}', 'current_run_id': f'run_{n:04}', 'created_at': f'2026-12-{n % 28 + 1:02}T12:00:00Z', 'status': 'completed', 'preserve_evidence': False} for n in range(45)]
        store.run.side_effect = lambda run_id: {'id': run_id, 'assessment_id': 'snapshot'}
        store.report.return_value = {'assessment': {'concern': 'elevated'}}
        page = listings(store, query={'q': '0044', 'concern': 'elevated'})
        self.assertIn('inv_0044', page)
        self.assertNotIn('inv_0001', page)
        self.assertIn('1 matching investigations', page)
        page = listings(store, query={'concern': 'high'})
        self.assertIn('No investigations match', page)
        page = listings(store, query={'page': '2', 'sort': 'oldest'})
        self.assertIn('Page 2', page)
        self.assertIn('Previous', page)
        self.assertIn('Next', page)
        page = listings(store, query={'q': '\"><script>x</script>'})
        self.assertNotIn('<script>x</script>', page)
        self.assertIn('&lt;script&gt;', page)
