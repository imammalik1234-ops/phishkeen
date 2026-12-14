"""Regressions from the Batch 1 review; synthetic manifests and clocks only."""
import unittest

from support import Harness, fixture, id_
from phishkeen_contracts.validation import ContractError, digest


class PerRunLimitsTests(unittest.TestCase):
    def ready(self, manifest):
        harness = Harness(manifest=manifest, ready=False)
        harness.send("hello", {"nonce": harness.session.nonce, "selected_version": "1.0.0",
                               "image_digest": manifest["worker_image_digest"]})
        harness.send("ready", {"profile_id": manifest["profile_id"], "manifest_sha256": digest(manifest)})
        return harness

    def test_input_limit_checked_before_assignment_changes_state(self):
        manifest = fixture("manifest")
        manifest["resource_limits"]["raw_input_bytes"] = 1
        harness = self.ready(manifest)
        with self.assertRaisesRegex(ContractError, "INPUT_LIMIT"):
            harness.session.assign(id_("inv"), id_("run"), id_("lease"), id_("ev"),
                                   fixture("graph")["objects"][0])
        self.assertIsNone(harness.session.scope)
        self.assertEqual("ready", harness.session.phase)

    def test_analysis_deadline_rejects_heartbeat(self):
        manifest = fixture("manifest")
        manifest["resource_limits"]["analysis_ms"] = 1
        harness = Harness(manifest=manifest)
        harness.now = 1
        with self.assertRaisesRegex(ContractError, "ANALYSIS_TIMEOUT"):
            harness.send("heartbeat", {"elapsed_ms": 1000})

    def test_analysis_deadline_exact_boundary_and_no_heartbeat_extension(self):
        manifest = fixture("manifest")
        manifest["resource_limits"]["analysis_ms"] = 10
        harness = Harness(manifest=manifest)
        harness.now = 0.009
        harness.send("heartbeat", {"elapsed_ms": 9})
        harness.now = 0.010
        with self.assertRaisesRegex(ContractError, "ANALYSIS_TIMEOUT"):
            harness.send("heartbeat", {"elapsed_ms": 10})
