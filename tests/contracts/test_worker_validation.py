"""Discriminator dispatch must accept exactly the unchanged v1 message schema."""
import copy
import unittest
from unittest.mock import patch

from phishkeen_contracts import validation as v
from support import fixture, id_


def messages():
    handle = id_('handle')
    stream = id_('stream')
    digest = 'a' * 64
    image = 'sha256:' + digest
    binding = {'handle': handle, 'stream_id': stream}
    acknowledgement = {'message_id': id_('msg'), 'sequence': 1}
    payloads = {
        'challenge': {'nonce': digest, 'supported_versions': ['1.0.0']},
        'hello': {'nonce': digest, 'selected_version': '1.0.0', 'image_digest': image},
        'register': {'key_id': 'fixture-key', 'image_digest': image},
        'ready': {'profile_id': 'fixture', 'manifest_sha256': digest},
        'job_assign': {'input_handle': handle, 'input_stream_id': stream, 'input_sha256': digest,
                       'input_bytes': 1, 'lease_expires_at': '2026-12-20T00:00:00Z', 'manifest': fixture('manifest')},
        'input_chunk_ack': {'stream_id': stream, 'offset': 0, 'byte_length': 1},
        'input_received': binding | {'byte_length': 1, 'sha256': digest},
        'heartbeat': {'elapsed_ms': 1},
        'progress': {'phase': 'inspection', 'completed_targets': 0},
        'observation': {'kind': 'coverage', 'value': {'target_candidate': 'input',
            'analyzer': {'id': 'fixture.static', 'version': '1.0.0'}, 'outcome': 'completed',
            'reason_code': 'fixture_only', 'limits': [], 'diagnostic_id': None}},
        'object_offer': {'candidate_id': 'descriptor_0', 'byte_length': 1, 'sha256': digest, 'representation': 'parsed_message'},
        'object_grant': binding | {'candidate_id': 'descriptor_0'},
        'object_begin': binding, 'object_end': binding,
        'cancel': {'reason': 'analyst_request'},
        'terminal': {'reason': 'finished', 'evidence_count': 0, 'finding_count': 0, 'coverage_count': 0, 'object_count': 0},
        'ack_received': acknowledgement, 'ack_accepted': acknowledgement,
        'ack_committed': {'message_id': id_('msg'), 'snapshot_id': id_('snap'), 'snapshot_sha256': digest},
        'shutdown': {'reason': 'committed'}, 'shutdown_ack': {'reason': 'committed'},
    }
    for kind, payload in payloads.items():
        handshake = kind in {'challenge', 'hello', 'register', 'ready'}
        yield {'schema_version': '1.0.0', 'protocol_version': '1.0.0', 'type': kind,
               'message_id': id_('msg'), 'application_epoch': id_('epoch'), 'worker_generation': id_('gen'),
               'sequence': 1, 'investigation_id': None if handshake else id_('inv'),
               'run_id': None if handshake else id_('run'), 'lease_id': None if handshake else id_('lease'),
               'payload': copy.deepcopy(payload), 'auth_tag': digest}


class WorkerValidationTests(unittest.TestCase):
    def assert_equivalent(self, value):
        expected = v.validator('WorkerMessage').is_valid(value)
        try:
            v.validate('WorkerMessage', value)
        except v.ContractError:
            actual = False
        else:
            actual = True
        self.assertEqual(actual, expected)

    def test_all_message_variants_remain_valid(self):
        values = list(messages())
        self.assertEqual({m['type'] for m in values}, set(v.worker_validators()))
        for value in values:
            with self.subTest(kind=value['type']):
                self.assertTrue(v.validator('WorkerMessage').is_valid(value))
                self.assert_equivalent(value)

    def test_missing_and_extra_fields_match_full_schema(self):
        for original in messages():
            for field in original:
                value = copy.deepcopy(original)
                del value[field]
                self.assert_equivalent(value)
            for target in ('envelope', 'payload'):
                value = copy.deepcopy(original)
                (value if target == 'envelope' else value['payload'])['command'] = 'unauthorized'
                self.assert_equivalent(value)
            for field in original['payload']:
                value = copy.deepcopy(original)
                del value['payload'][field]
                self.assert_equivalent(value)

    def test_wrong_discriminators_payloads_and_scope_types_match_full_schema(self):
        for original in messages():
            for field, values in [('type', [None, [], {}, 1, 'unknown']),
                                  ('payload', [None, [], {'reason': 'invalid'}]),
                                  ('run_id', [False, 1, 'wrong-scope']),
                                  ('auth_tag', ['x' * 64, 'a' * 63]), ('sequence', [-1, True])]:
                for bad in values:
                    self.assert_equivalent(original | {field: bad})
        for value in (None, [], '', 1):
            self.assert_equivalent(value)

    def test_schema_changes_that_break_disjointness_fail_closed(self):
        for change in ('duplicate', 'optional', 'wider_type', 'outer_constraint'):
            bundle = copy.deepcopy(v.BUNDLE)
            definition = bundle['$defs']['WorkerMessage']
            branch = definition['oneOf'][0]
            if change == 'duplicate': definition['oneOf'].append(copy.deepcopy(branch))
            if change == 'optional': branch['required'].remove('type')
            if change == 'wider_type': branch['properties']['type'] = {'type': 'string'}
            if change == 'outer_constraint': definition['maxProperties'] = 1
            v.worker_validators.cache_clear()
            try:
                with patch.object(v, 'BUNDLE', bundle), self.assertRaisesRegex(v.ContractError, 'WORKER_SCHEMA_DISCRIMINATOR'):
                    v.worker_validators()
            finally:
                v.worker_validators.cache_clear()
