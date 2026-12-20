"""Presentation examples remain inert, immutable and separate from real analysis."""
from dataclasses import FrozenInstanceError, replace
import re
import unittest
from phishkeen_app.experience import EXAMPLES, DemoObservation, demo_report, url_workspace


class ConsumerExperienceTests(unittest.TestCase):
    def test_demonstrations_are_typed_immutable_and_cover_uncertainty(self):
        self.assertEqual(len({c.slug for c in EXAMPLES}), len(EXAMPLES))
        self.assertEqual({c.concern for c in EXAMPLES}, {'low','high','elevated','undetermined'})
        for case in EXAMPLES:
            self.assertEqual(case.mode, 'demonstration')
            with self.assertRaises(FrozenInstanceError): case.title = 'changed'
            self.assertTrue(case.observations and case.next_step)
            for host in re.findall(r'https?://([^/\s]+)', case.source):
                self.assertTrue(host.endswith('.test'))

    def test_demo_result_never_claims_to_be_a_real_scan(self):
        for case in EXAMPLES:
            rendered = demo_report(case)
            self.assertIn('SYNTHETIC DEMONSTRATION', rendered)
            self.assertIn('NOT AN ANALYSIS OF YOUR CONTENT', rendered)
            self.assertIn('not saved in real scan history', rendered)
            self.assertNotIn('data-action="save"', rendered)
            self.assertNotIn('snapshot_sha256', rendered)
            self.assertNotIn('href="https:', rendered)

    def test_all_demonstration_fields_escape_untrusted_markup(self):
        attack = '<img src="https://example.invalid/pixel" onerror="window.pwned=1">'
        case = replace(EXAMPLES[0], source=attack, title=attack, summary=attack, next_step=attack,
                       observations=(DemoObservation(attack, attack, attack),))
        rendered = demo_report(case)
        self.assertNotIn('<img', rendered)
        self.assertIn('&lt;img', rendered)
        self.assertNotIn('href="https:', rendered)

    def test_url_workspace_is_explicitly_unconnected(self):
        rendered = url_workspace()
        self.assertIn('NOT A DETECTION SERVICE', rendered)
        self.assertIn('not connected', rendered)
        self.assertIn('No address is fetched', rendered)
        self.assertNotIn('type="url"', rendered)  # Native browser navigation is never a submission path.
