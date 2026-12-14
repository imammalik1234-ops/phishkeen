from pathlib import Path
import tempfile
import unittest

from phishkeen_app.backup import backup, restore
from phishkeen_app.storage import Store
from storage_support import prepare


class BackupTests(unittest.TestCase):
    def test_encrypted_roundtrip_and_current_deletion_tombstones(self):
        with tempfile.TemporaryDirectory(prefix="pk-backup-test-", dir="/tmp") as directory:
            root = Path(directory)
            state = root / "source"
            store = Store(state)
            inv, report = prepare(store)
            store.commit_report(report["run_id"], report)
            store.save(report["run_id"])
            store.close()
            archive = root / "backup.enc"
            password = b"Synthetic-test-password-only"
            receipt = backup(state, archive, password)
            self.assertEqual(receipt["objects"], 9)
            self.assertNotIn(b"synthetic", archive.read_bytes())
            restored = root / "restored"
            restore(archive, restored, password, current_state=state)
            store = Store(restored)
            try:
                self.assertEqual(store.report(report["run_id"]), report)
                self.assertEqual(len(store.history(saved_only=True)), 1)
                self.assertEqual(len(list(store.objects.iterdir())), 9)
            finally:
                store.close()
            store = Store(state)
            store.delete(inv["id"])
            store.reconcile()
            store.close()
            deleted_restore = root / "deleted-restore"
            restore(archive, deleted_restore, password, current_state=state)
            store = Store(deleted_restore)
            try:
                self.assertEqual(store.history(), [])
                self.assertEqual(list(store.objects.iterdir()), [])
            finally:
                store.close()

    def test_wrong_password_and_tampering_do_not_activate_destination(self):
        with tempfile.TemporaryDirectory(prefix="pk-backup-test-", dir="/tmp") as directory:
            root = Path(directory)
            store = Store(root / "source")
            store.close()
            password = b"Synthetic-test-password-only"
            archive = root / "backup.enc"
            backup(root / "source", archive, password)
            for mutation in (False, True):
                if mutation:
                    raw = bytearray(archive.read_bytes()); raw[-1] ^= 1; archive.write_bytes(raw)
                with self.assertRaises(ValueError):
                    restore(archive, root / "target", b"Wrong-test-password!" if not mutation else password, new_install=True)
                self.assertFalse((root / "target").exists())

    def test_live_owner_prevents_backup_and_restore_requires_tombstone_choice(self):
        with tempfile.TemporaryDirectory(prefix="pk-backup-test-", dir="/tmp") as directory:
            root = Path(directory)
            store = Store(root / "source")
            try:
                with self.assertRaises(ValueError):
                    backup(root / "source", root / "backup.enc", b"Synthetic-test-password-only")
            finally:
                store.close()
            with self.assertRaises(ValueError):
                restore(root / "absent", root / "target", b"Synthetic-test-password-only")
