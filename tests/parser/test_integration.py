import copy
from dataclasses import replace
import hashlib
import io
import json
import os
from pathlib import Path
import tempfile
import unittest

from phishkeen_contracts.validation import ContractError, validate_graph, verify_object
from phishkeen_parser.contracts import encode_bundle
from phishkeen_parser.integration import investigate
from phishkeen_parser.parser import parse_email
from phishkeen_parser.policy import ParserPolicy
from phishkeen_parser.supervisor import WorkerFailure
from samples import SIMPLE, multipart


class IntegrationTests(unittest.TestCase):
    def setUp(self):
        self.scratch = tempfile.TemporaryDirectory(prefix="phishkeen-integration-tests-", dir="/tmp")
        self.addCleanup(self.scratch.cleanup)

    def local_runner(self, admitted, policy, **_):
        raw = admitted.read_at(0, 65536)
        return encode_bundle(*parse_email(raw, policy))

    def assert_clean(self):
        self.assertEqual([], list(Path(self.scratch.name).iterdir()))

    def test_complete_real_subprocess_workflow(self):
        raw = multipart([SIMPLE, b"Content-Type: text/html\r\n\r\n<p>inert</p>"])
        with investigate(io.BytesIO(raw), parent=self.scratch.name, expected_bytes=len(raw)) as result:
            self.assertEqual("completed", result.coverage[0]["outcome"])
            self.assertEqual(3, len(result.parts))
            self.assertEqual(5, len(result.graph["objects"]))
            self.assertEqual(hashlib.sha256(raw).hexdigest(), result.graph["objects"][0]["sha256"])
            self.assertEqual({"analyzer_reported"}, {e["trust"] for e in result.graph["evidence"][1:]})
            for manifest in result.graph["objects"][1:]:
                verify_object(manifest, result.read_descriptor(manifest["id"]))
            validate_graph(result.graph)
            self.assertEqual(result.coverage_plan[0]["target_id"], result.coverage[0]["target_id"])
            object_id = result.graph["objects"][1]["id"]
        self.assertTrue(result.closed)
        with self.assertRaisesRegex(ValueError, "INPUT_UNAVAILABLE"):
            result.read_descriptor(object_id)
        self.assert_clean()

    def test_partial_real_subprocess_workflow(self):
        raw = multipart([SIMPLE], close=False)
        with investigate(io.BytesIO(raw), parent=self.scratch.name) as result:
            self.assertEqual("partial", result.coverage[0]["outcome"])
            self.assertFalse(result.message["complete"])
        self.assert_clean()

    def test_chunked_large_input_crosses_real_process_pipes(self):
        raw = b"Content-Type: text/plain\r\n\r\n" + b"inert " * 200000
        with investigate(io.BytesIO(raw), parent=self.scratch.name, expected_bytes=len(raw)) as result:
            self.assertEqual("completed", result.coverage[0]["outcome"])
            self.assertEqual(1200000, result.parts[0]["encoded_body_bytes"])
        self.assert_clean()

    def test_limited_workflow_retains_valid_evidence(self):
        raw = multipart([SIMPLE] * 10)
        with investigate(io.BytesIO(raw), parent=self.scratch.name,
                         policy=replace(ParserPolicy(), mime_parts=2)) as result:
            self.assertEqual("limit_exceeded", result.coverage[0]["outcome"])
            self.assertEqual(2, len(result.parts))
            validate_graph(result.graph)
        self.assert_clean()

    def test_inconsistent_or_unauthorized_result_rejected_and_cleaned(self):
        for mutation in ("path", "hash", "scope", "malformed"):
            def runner(admitted, policy, **_):
                if mutation == "malformed":
                    return b"not JSON"
                message, parts = parse_email(SIMPLE, policy)
                if mutation == "path":
                    parts[0]["storage_path"] = "../../escape"
                elif mutation == "scope":
                    message["input_sha256"] = "0" * 64
                raw = encode_bundle(message, parts)
                if mutation == "hash":
                    bundle = json.loads(raw)
                    bundle["objects"][0]["sha256"] = "0" * 64
                    raw = json.dumps(bundle).encode()
                return raw
            with self.subTest(mutation=mutation), self.assertRaises(ContractError):
                with investigate(io.BytesIO(SIMPLE), parent=self.scratch.name, runner=runner):
                    self.fail("invalid parser result was admitted")
            self.assert_clean()

    def test_graph_unknown_reference_rejected(self):
        with investigate(io.BytesIO(SIMPLE), parent=self.scratch.name, runner=self.local_runner) as result:
            graph = copy.deepcopy(result.graph)
            graph["edges"][0]["parent_id"] = "ev_00000000-0000-4000-8000-000000000099"
            with self.assertRaises(ContractError):
                validate_graph(graph)

    def test_app_owned_failure_coverage_and_cleanup(self):
        for code, outcome in (("PARSER_FAILURE", "failed"), ("PARSER_TIMEOUT", "limit_exceeded"),
                              ("PARSER_OUTPUT_LIMIT", "limit_exceeded"), ("PARSER_CANCELLED", "skipped")):
            def runner(*args, **kwargs):
                raise WorkerFailure(code)
            with self.subTest(code=code):
                with investigate(io.BytesIO(SIMPLE), parent=self.scratch.name, runner=runner) as result:
                    self.assertEqual(outcome, result.coverage[0]["outcome"])
                    self.assertEqual("application", result.coverage[0]["source"])
                    self.assertEqual(1, len(result.graph["objects"]))
                    if code == "PARSER_OUTPUT_LIMIT":
                        self.assertEqual("parser_transport_bytes", result.coverage[0]["limits"][0]["name"])
                        self.assertEqual(ParserPolicy().transport_bytes, result.coverage[0]["limits"][0]["maximum"])
            self.assert_clean()

    def test_consumer_exception_cleanup(self):
        with self.assertRaisesRegex(RuntimeError, "consumer"):
            with investigate(io.BytesIO(SIMPLE), parent=self.scratch.name, runner=self.local_runner):
                raise RuntimeError("consumer")
        self.assert_clean()

    def test_unexpected_transport_exception_cleanup(self):
        def runner(*args, **kwargs):
            raise RuntimeError("synthetic transport failure")
        with self.assertRaisesRegex(RuntimeError, "synthetic transport failure"):
            with investigate(io.BytesIO(SIMPLE), parent=self.scratch.name, runner=runner):
                self.fail("failed runner yielded a result")
        self.assert_clean()

    def test_input_reference_not_exposed_as_worker_path(self):
        def runner(admitted, policy, **options):
            self.assertFalse(hasattr(admitted, "path"))
            self.assertFalse(hasattr(admitted, "fileno"))
            return self.local_runner(admitted, policy)
        with investigate(io.BytesIO(SIMPLE), parent=self.scratch.name, runner=runner):
            pass
        self.assert_clean()
