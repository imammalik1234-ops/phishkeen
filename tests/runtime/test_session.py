from concurrent.futures import ThreadPoolExecutor
import io
from pathlib import Path
import socket
import tempfile
from types import SimpleNamespace
import unittest

from phishkeen_app.config import POLICY, manifest, utc
from phishkeen_app.reports import build
from phishkeen_app.storage import Store
from phishkeen_contracts.ipc import Registration
from phishkeen_contracts.validation import identifier, validate_graph
from phishkeen_input import InputLimits, InputStore
from phishkeen_runtime.session import Session
from phishkeen_runtime.worker import serve


class SessionTests(unittest.TestCase):
    def test_real_socket_worker_parser_and_durable_snapshot(self):
        cases = ((b"From: Alice <alice@example.test>\r\nSubject: inert fixture\r\n\r\nhello", "completed", None),
                 (b'From: "ceo@trusted.example" <sender@other.example>\r\nReply-To: reply@third.example\r\n'
                  b'Subject: Synthetic deceptive link\r\nContent-Type: text/html; charset=utf-8\r\n\r\n'
                  b'<script>window.__pk_xss=1</script><a href="https://bank.example.attacker.test/login">https://bank.example/</a>'
                  b'<img src="https://remote.invalid/pixel">', "completed", None),
                 (b"Subject: inert fixture\r\n\r\nhello", "partial", "sender_header_missing_or_ambiguous"),
                 (b"From: alice@example.test\r\nContent-Type: multipart/mixed; boundary=missing\r\n\r\nhello", "partial", "mime_inventory_incomplete"),
                 (b'From: alice@example.test\r\nContent-Type: text/html; charset=utf-8\r\n\r\n<a href="http://evil.example/">https://bank.example/</a>', "completed", None))
        for raw, outcome, gap in cases:
            with self.subTest(outcome=outcome), tempfile.TemporaryDirectory(prefix="pk-ipc-test-", dir="/tmp") as directory:
                store = Store(Path(directory) / "state")
                epoch, generation, lease = identifier("epoch"), identifier("generation"), identifier("lease")
                frozen = manifest("sha256:" + "a" * 64)
                inv = store.create({"schema_version": "1.0.0", "input_kind": "eml", "profile_id": frozen["profile_id"], "preserve_evidence": False}, frozen, epoch)
                limits = InputLimits(POLICY.raw_input_bytes, 65536, 1000, 120000, 1, POLICY.raw_input_bytes)
                left, right = socket.socketpair()
                try:
                    with InputStore(limits, parent="/tmp") as inputs:
                        store.update(inv["current_run_id"], "input_started")
                        with inputs.receive(io.BytesIO(raw), investigation_id=inv["id"], run_id=inv["current_run_id"], expected_bytes=len(raw)) as admitted:
                            store.put(admitted.manifest["id"], [raw])
                            store.track_object(admitted.manifest)
                            store.update(inv["current_run_id"], "input_finalized")
                            provision = {"application_epoch": epoch, "worker_generation": generation,
                                "investigation_id": inv["id"], "run_id": inv["current_run_id"], "lease_id": lease,
                                "image_digest": frozen["worker_image_digest"], "key_id": "synthetic-key", "key": bytes(range(32)).hex()}
                            registration = Registration(epoch, generation, frozen["worker_image_digest"], provision["key_id"], bytes.fromhex(provision["key"]))
                            session = Session(left, registration, frozen, admitted, lease)
                            def assigned():
                                store.update(inv["current_run_id"], "dispatch", started_at=utc(), worker_generation=generation)
                            def commit(result, reason):
                                store.update(inv["current_run_id"], "worker_terminal")
                                report = build(store.run(inv["current_run_id"]), result, reason=reason)
                                for key, value in result._descriptor_bytes.items():
                                    store.put(key, [value])
                                return store.commit_report(inv["current_run_id"], report)
                            # Close the peer before joining on an assertion/IPC
                            # failure, so a blocked worker cannot hang the suite.
                            with ThreadPoolExecutor(max_workers=1) as pool, right:
                                worker = pool.submit(serve, right, provision)
                                report = session.run([raw], assigned=assigned, commit=commit)
                                worker.result(timeout=10)
                            self.assertEqual(report["run_state"], outcome)
                            self.assertEqual(len(report["coverage_plan"]), 5)
                            self.assertEqual(len(report["coverage"]), 5)
                            self.assertEqual({c["analyzer"]["id"] for c in report["coverage"]}, {a["id"] for a in frozen["analyzers"]})
                            self.assertTrue(all(c["target_id"] == admitted.evidence["id"] for c in report["coverage"]))
                            if gap:
                                self.assertIn(gap, {c["reason_code"] for c in report["coverage"]})
                            else:
                                self.assertTrue(all(c["outcome"] == "completed" for c in report["coverage"]))
                            if b"evil.example" in raw or b"bank.example.attacker.test" in raw:
                                self.assertIn("url.display_mismatch", {f["rule_id"] for f in report["findings"]})
                                self.assertEqual(report["assessment"]["concern"], "elevated")
                                if b"bank.example.attacker.test" in raw:
                                    self.assertTrue({'identity.display_address', 'identity.reply_domain'}
                                                    <= {f['rule_id'] for f in report['findings']})
                            elif gap:
                                self.assertEqual(report["assessment"]["concern"], "undetermined")
                            else:
                                self.assertEqual(report["assessment"]["concern"], "none_detected")
                            validate_graph(report["graph"], actual_objects={o["id"]: store.read_object(o) for o in report["graph"]["objects"]})
                            self.assertEqual(store.report(inv["current_run_id"]), report)
                            self.assertEqual(session.admission.phase, "closed")
                            store.reconcile(startup=False)
                            self.assertFalse((store.objects / admitted.manifest["id"]).exists())
                finally:
                    left.close(); right.close(); store.close()
