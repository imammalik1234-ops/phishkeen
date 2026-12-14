import copy
import json
import os
from pathlib import Path
import selectors
import subprocess
import sys
import tempfile
import unittest

from phishkeen_app.config import manifest
from phishkeen_app.storage import Store
from phishkeen_contracts.validation import ContractError, canonical, digest, identifier
from storage_support import prepare


class StorageTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix="pk-storage-", dir="/tmp")
        self.root = Path(self.temp.name)
        self.store = Store(self.root)

    def tearDown(self):
        self.store.close()
        self.temp.cleanup()

    def test_manifest_is_explicitly_unqualified(self):
        value = manifest("sha256:" + "a" * 64)
        self.assertEqual(value["qualified_profiles"], [])
        self.assertEqual(value["capabilities"][0]["status"], "not_qualified")

    def test_single_owner_and_private_files(self):
        with self.assertRaises(ContractError):
            Store(self.root)
        self.assertEqual((self.root / "phishkeen.sqlite3").stat().st_mode & 0o777, 0o600)
        self.assertEqual(self.store.db.execute("PRAGMA synchronous").fetchone()[0], 3)
        self.assertEqual(self.store.db.execute("PRAGMA journal_mode").fetchone()[0], "delete")

    def test_commit_immutable_replay_and_temporary_cleanup(self):
        inv, report = prepare(self.store)
        self.store.commit_report(report["run_id"], report)
        frozen = canonical(self.store.report(report["run_id"]))
        self.store.reconcile(startup=False)
        self.assertEqual(self.store.run(report["run_id"])["state"], "completed")
        self.assertEqual(canonical(self.store.report(report["run_id"])), frozen)
        self.assertEqual(self.store.commit_report(report["run_id"], report), report)
        original = report["graph"]["objects"][0]
        with self.assertRaises(ContractError):
            self.store.live_object(original["id"])
        changed = copy.deepcopy(report)
        changed["assessment"]["rationale"] = "Changed analysis"
        changed["snapshot_sha256"] = digest({k:v for k,v in changed.items() if k != "snapshot_sha256"})
        with self.assertRaises(ContractError):
            self.store.commit_report(report["run_id"], changed)
        self.assertEqual(self.store.save(report["run_id"]), self.store.save(report["run_id"]))
        self.assertEqual(len(self.store.history(saved_only=True)), 1)
        self.assertEqual(self.store.db.execute("PRAGMA integrity_check").fetchone()[0], "ok")
        self.assertEqual(list(self.store.db.execute("PRAGMA foreign_key_check")), [])

    def test_missing_and_corrupt_objects_change_live_catalog_only(self):
        _, report = prepare(self.store)
        self.store.commit_report(report["run_id"], report)
        missing, corrupt = report["graph"]["objects"][1:3]
        (self.store.objects / missing["id"]).unlink()
        (self.store.objects / corrupt["id"]).write_bytes(b"wrong")
        counts = self.store.reconcile()
        self.assertEqual((counts["missing"], counts["corrupt"]), (1, 1))
        self.assertEqual(self.store.report(report["run_id"]), report)
        for obj in (missing, corrupt):
            with self.assertRaises(ContractError):
                self.store.live_object(obj["id"])

    def test_delete_is_idempotent_and_restart_recoverable(self):
        inv, report = prepare(self.store)
        self.store.commit_report(report["run_id"], report)
        receipt = self.store.delete(inv["id"])
        self.assertEqual(receipt, self.store.delete(inv["id"]))
        with self.assertRaises(ContractError):
            self.store.report(report["run_id"])
        self.store.close()
        self.store = Store(self.root)
        self.store.reconcile()
        self.assertEqual(os.listdir(self.store.objects), [])
        self.assertEqual(self.store.db.execute("SELECT count(*) FROM snapshots").fetchone()[0], 0)
        self.assertEqual(json.loads(self.store.db.execute("SELECT payload FROM deletion_tasks").fetchone()[0])["state"], "completed")

    def test_periodic_reconciliation_preserves_active_finalization(self):
        _, report = prepare(self.store)
        self.store.reconcile(startup=False)
        self.assertEqual(self.store.run(report["run_id"])["state"], "finalizing")
        self.assertEqual(len(os.listdir(self.store.objects)), len(report["graph"]["objects"]))

    def test_failed_snapshot_transaction_rolls_back_all_rows(self):
        _, report = prepare(self.store)
        def fail(phase):
            if phase == "before_commit":
                raise OSError("Synthetic disk failure")
        with self.assertRaises(OSError):
            self.store.commit_report(report["run_id"], report, hook=fail)
        self.assertEqual(self.store.db.execute("SELECT count(*) FROM snapshots").fetchone()[0], 0)
        self.assertEqual(self.store.db.execute("SELECT count(*) FROM evidence").fetchone()[0], 0)
        self.assertEqual(self.store.run(report["run_id"])["state"], "finalizing")

    def test_object_symlink_and_overwrite_rejected(self):
        key = identifier("object")
        (self.store.objects / key).symlink_to("/etc/passwd")
        with self.assertRaises(FileExistsError):
            self.store.put(key, [b"synthetic"])
        (self.store.objects / key).unlink()
        self.store.put(key, [b"synthetic"])
        with self.assertRaises(FileExistsError):
            self.store.put(key, [b"replacement"])
        self.assertEqual((self.store.objects / key).read_bytes(), b"synthetic")

    def test_settings_revision_conflict(self):
        patch = {"schema_version": "1.0.0", "expected_revision": 0, "saved_report_retention_days": 7}
        self.assertEqual(self.store.patch_settings(patch)["revision"], 1)
        with self.assertRaises(ContractError):
            self.store.patch_settings(patch)

    def test_selected_preservation_policy_survives_later_settings_change(self):
        self.store.patch_settings({"schema_version":"1.0.0","expected_revision":0,"preserved_evidence_retention_days":1})
        inv,report=prepare(self.store,preserve=True)
        deadline=self.store.preservation_deadline(inv["id"])
        self.store.patch_settings({"schema_version":"1.0.0","expected_revision":1,"preserved_evidence_retention_days":None})
        self.store.commit_report(report["run_id"],report)
        self.store.reconcile(startup=False)
        original=self.store.live_object(report["graph"]["objects"][0]["id"])
        self.assertEqual(original["retention"],"preserved_original")
        self.assertEqual({row[0] for row in self.store.db.execute("SELECT expires_at FROM object_expiry")},{deadline})


class CrashTests(unittest.TestCase):
    def test_sigkill_before_and_after_sqlite_commit(self):
        for phase, expected in (("objects_finalized", False), ("before_commit", False), ("committed", True)):
            with self.subTest(phase=phase), tempfile.TemporaryDirectory(prefix="pk-crash-", dir="/tmp") as directory:
                command = [sys.executable, "-B", str(Path(__file__).with_name("crash_writer.py")), directory, phase]
                environment = dict(os.environ, PYTHONPATH=str(Path(__file__).resolve().parents[2]))
                child = subprocess.Popen(command, stdout=subprocess.PIPE, stderr=subprocess.PIPE, env=environment)
                try:
                    with selectors.DefaultSelector() as selector:
                        selector.register(child.stdout, selectors.EVENT_READ)
                        self.assertTrue(selector.select(30), "Crash writer did not reach boundary")
                    run_id = child.stdout.readline().decode().strip()
                    self.assertTrue(run_id.startswith("run_"), child.stderr.read().decode() if child.poll() is not None else "No run")
                    child.kill()
                    child.communicate(timeout=10)
                    with StoreContext(Path(directory)) as store:
                        counts = store.reconcile()
                        self.assertEqual(store.db.execute("PRAGMA integrity_check").fetchone()[0], "ok")
                        self.assertEqual(list(store.db.execute("PRAGMA foreign_key_check")), [])
                        self.assertEqual(store.run(run_id)["state"], "completed" if expected else "interrupted")
                        self.assertEqual(store.db.execute("SELECT count(*) FROM snapshots").fetchone()[0], int(expected))
                        if expected:
                            self.assertEqual(store.report(run_id)["run_state"], "completed")
                        else:
                            self.assertEqual(os.listdir(store.objects), [])
                            self.assertEqual(counts["interrupted"], 1)
                finally:
                    if child.poll() is None:
                        child.kill()
                    child.communicate(timeout=10)


class StoreContext:
    def __init__(self, root): self.store = Store(root)
    def __enter__(self): return self.store
    def __exit__(self, *args): self.store.close()
