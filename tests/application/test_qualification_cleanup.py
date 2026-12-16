"""Cleanup qualification must converge, fail on residue and reject corruption."""
import json
from pathlib import Path
import sys
import unittest
from unittest.mock import patch
from phishkeen_contracts.validation import ContractError

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / 'tools'))
try:
    from qualify_runtime import settled_cleanup
finally:
    sys.path.pop(0)


class CleanupQualificationTests(unittest.TestCase):
    def test_transient_post_commit_residue_must_reach_exactly_zero(self):
        with patch('qualify_runtime.docker', side_effect=[json.dumps({'temporary_available':1,'integrity':'ok'}), json.dumps({'temporary_available':0,'integrity':'ok'})]):
            metadata, receipt = settled_cleanup('synthetic', pause=lambda _: None)
        self.assertEqual(metadata['temporary_available'], 0)
        self.assertEqual(receipt['first_probe_temporary_available'], 1)
        self.assertEqual(receipt['probes'], 2)

    def test_persistent_residue_is_not_accepted(self):
        ticks = iter([0, 0, 11])
        with patch('qualify_runtime.docker', return_value=json.dumps({'temporary_available':1,'integrity':'ok'})):
            with self.assertRaisesRegex(ContractError, 'DURABLE_CLEANUP'):
                settled_cleanup('synthetic', clock=lambda: next(ticks), pause=lambda _: None)

    def test_zero_objects_does_not_hide_corrupt_database(self):
        with patch('qualify_runtime.docker', return_value=json.dumps({'temporary_available':0,'integrity':'corrupt'})):
            with self.assertRaisesRegex(ContractError, 'DURABLE_CLEANUP'):
                settled_cleanup('synthetic')
