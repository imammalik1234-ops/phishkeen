"""Synthetic streams only; temporary bytes live under Linux /tmp, never the repo."""

from concurrent.futures import ThreadPoolExecutor
from dataclasses import replace
import hashlib
import io
import os
from pathlib import Path
import stat
import tempfile
import threading
import unittest
from unittest.mock import patch

from phishkeen_contracts.validation import ContractError, identifier, validate, validate_graph
from phishkeen_input import InputLimits, InputRejected, InputStore
from phishkeen_input.storage import REPOSITORY, ScratchDirectory


SMALL = b"From: analyst@example.invalid\r\nSubject: Synthetic\r\n\r\nHello.\x00\xff\r\n"


class CheckedStream:
    def __init__(self, data):
        self.data = io.BytesIO(data)
        self.requests = []

    def read(self, size):
        if size <= 0:
            raise AssertionError("unbounded read")
        self.requests.append(size)
        return self.data.read(size)


class Clock:
    def __init__(self):
        self.now = 0

    def __call__(self):
        return self.now


class AdmissionTests(unittest.TestCase):
    def setUp(self):
        self.parent = tempfile.TemporaryDirectory(prefix="pkday3-tests-", dir="/tmp")
        self.addCleanup(self.parent.cleanup)
        self.limits = InputLimits(1024, 17, 1000, 5000, 4, 4096)
        self.scope = {"investigation_id": identifier("investigation"), "run_id": identifier("run")}
        self.store = InputStore(self.limits, parent=self.parent.name)
        self.addCleanup(self.store.close)

    def receive(self, stream, **options):
        return self.store.receive(stream, **self.scope, **options)

    def assert_error(self, code, stream, **options):
        with self.assertRaises(InputRejected) as caught:
            with self.receive(stream, **options):
                self.fail("rejected input was yielded")
        self.assertEqual(code, caught.exception.code)
        self.assertEqual(0, self.store._active)
        self.assertEqual([], os.listdir(self.store._scratch.descriptor))

    def test_small_exact_original_hash_and_schema(self):
        source = CheckedStream(SMALL)
        with self.receive(source) as result:
            self.assertEqual(hashlib.sha256(SMALL).hexdigest(), result.manifest["sha256"])
            self.assertEqual(len(SMALL), result.manifest["byte_length"])
            validate("ObjectManifest", result.manifest)
            validate("Evidence", result.evidence)
            graph = {"schema_version": "1.0.0", **self.scope, "objects": [result.manifest],
                     "evidence": [result.evidence], "edges": []}
            validate_graph(graph, {result.manifest["id"]: SMALL})
            self.assertEqual(SMALL[:17], result.read_at(0, 17))
        self.assertTrue(all(0 < size <= 17 for size in source.requests))

    def test_empty(self):
        self.assert_error("INVALID_REQUEST", io.BytesIO())

    def test_exact_limit_needs_only_one_byte_eof_probe(self):
        source = CheckedStream(b"x" * 1024)
        with self.receive(source) as result:
            self.assertEqual(1024, result.manifest["byte_length"])
        self.assertEqual(1, source.requests[-1])

    def test_overflow_stops_after_first_excess_byte(self):
        source = CheckedStream(b"x" * 2048)
        self.assert_error("UPLOAD_TOO_LARGE", source)
        self.assertEqual(1025, source.data.tell())

    def test_large_generated_stream_without_whole_input_allocation(self):
        limits = InputLimits(2**20, 4096, 1000, 5000, 1, 2**20)
        # Fixed block producer also computes an independent expected digest.
        expected = hashlib.sha256()
        for _ in range(256):
            expected.update(b"x" * 4096)
        class Blocks:
            remaining = 2**20
            def read(self, size):
                amount = min(size, self.remaining)
                self.remaining -= amount
                return b"x" * amount
        with InputStore(limits, parent=self.parent.name) as store:
            with store.receive(Blocks(), **self.scope) as result:
                self.assertEqual(expected.hexdigest(), result.manifest["sha256"])

    def test_short_chunks_are_not_eof(self):
        class SingleBytes(CheckedStream):
            def read(self, size):
                return super().read(min(size, 1))
        with self.receive(SingleBytes(SMALL)) as result:
            self.assertEqual(len(SMALL), result.manifest["byte_length"])

    def test_known_length_disconnect(self):
        self.assert_error("UPLOAD_INCOMPLETE", io.BytesIO(SMALL), expected_bytes=len(SMALL) + 1)

    def test_declared_length_never_overrides_actual_limit(self):
        self.assert_error("UPLOAD_TOO_LARGE", io.BytesIO(b"x" * 1025), expected_bytes=999999)

    def test_false_short_declared_length_rejected(self):
        self.assert_error("UPLOAD_INCOMPLETE", io.BytesIO(SMALL), expected_bytes=1)

    def test_read_failure(self):
        class Broken:
            calls = 0
            def read(self, size):
                self.calls += 1
                if self.calls == 1:
                    return b"x"
                raise OSError("sensitive diagnostic")
        self.assert_error("UPLOAD_INCOMPLETE", Broken())

    def test_read_eof_exception(self):
        class Broken:
            def read(self, size):
                raise EOFError()
        self.assert_error("UPLOAD_INCOMPLETE", Broken())

    def test_interruption(self):
        class Interrupted:
            def read(self, size):
                raise KeyboardInterrupt()
        with self.assertRaises(KeyboardInterrupt):
            with self.receive(Interrupted()):
                self.fail()
        self.assertEqual(0, self.store._active)

    def test_invalid_stream_returns(self):
        for value in (None, "text", bytearray(b"x"), b"x" * 18):
            class Invalid:
                def read(self, size):
                    return value
            with self.subTest(value=type(value).__name__):
                self.assert_error("UPLOAD_INCOMPLETE", Invalid())

    def test_cancel_before_read(self):
        source = CheckedStream(SMALL)
        self.assert_error("INTERRUPTED", source, cancelled=lambda: True)
        self.assertEqual([], source.requests)

    def test_cancel_after_read(self):
        event = threading.Event()
        class Cancel(CheckedStream):
            def read(self, size):
                event.set()
                return super().read(size)
        self.assert_error("INTERRUPTED", Cancel(SMALL), cancelled=event.is_set)

    def test_timeout_exception(self):
        class TimedOut:
            def read(self, size):
                raise TimeoutError()
        self.assert_error("UPLOAD_TIMEOUT", TimedOut())

    def test_idle_deadline_after_late_read(self):
        clock = Clock()
        class Late(CheckedStream):
            def read(self, size):
                clock.now += 1
                return super().read(size)
        with patch.object(self.store, "_clock", clock):
            self.assert_error("UPLOAD_TIMEOUT", Late(SMALL))

    def test_absolute_deadline_not_reset_by_progress(self):
        clock = Clock()
        class Trickle(CheckedStream):
            def read(self, size):
                clock.now += .6
                return super().read(1)
        with patch.object(self.store, "_clock", clock):
            self.assert_error("UPLOAD_TIMEOUT", Trickle(SMALL))

    def test_disk_full(self):
        with patch("phishkeen_input.admission.os.write", side_effect=OSError("disk full")):
            self.assert_error("UPLOAD_QUOTA", io.BytesIO(SMALL))

    def test_short_write(self):
        with patch("phishkeen_input.admission.os.write", return_value=1):
            self.assert_error("UPLOAD_QUOTA", io.BytesIO(SMALL))

    def test_fsync_failure(self):
        with patch("phishkeen_input.admission.os.fsync", side_effect=OSError("sync")):
            self.assert_error("UPLOAD_QUOTA", io.BytesIO(SMALL))

    def test_transient_initial_unlink_failure_is_cleaned(self):
        unlink = os.unlink
        calls = 0
        def fail_once(*args, **kwargs):
            nonlocal calls
            calls += 1
            if calls == 1:
                raise OSError("synthetic transient unlink failure")
            return unlink(*args, **kwargs)
        with patch("phishkeen_input.storage.os.unlink", side_effect=fail_once):
            self.assert_error("UPLOAD_QUOTA", io.BytesIO(SMALL))

    def test_persistent_cleanup_failure_is_visible_and_blocks_close(self):
        with patch("phishkeen_input.storage.os.unlink", side_effect=OSError("synthetic unlink failure")):
            with self.assertRaises(InputRejected) as caught:
                with self.receive(io.BytesIO(SMALL)):
                    self.fail()
        self.assertEqual("UPLOAD_QUOTA", caught.exception.code)
        self.assertEqual(0, self.store._active)
        with self.assertRaises(OSError):
            self.store.close()
        # Test owns this generated directory; clear only this exact empty file.
        names = os.listdir(self.store._scratch.descriptor)
        self.assertEqual(1, len(names))
        os.unlink(names[0], dir_fd=self.store._scratch.descriptor)

    def test_exception_after_finalization_closes_exact_descriptor(self):
        with self.assertRaises(RuntimeError):
            with self.receive(io.BytesIO(SMALL)) as result:
                descriptor = result._descriptor
                raise RuntimeError("synthetic consumer failure")
        with self.assertRaises(OSError):
            os.fstat(descriptor)

    def test_temporary_lifecycle_no_named_file_and_revoked_reference(self):
        with self.receive(io.BytesIO(SMALL)) as result:
            info = os.fstat(result._descriptor)
            self.assertEqual(0, info.st_nlink)
            self.assertEqual(0o600, stat.S_IMODE(info.st_mode))
            self.assertFalse(os.get_inheritable(result._descriptor))
            self.assertEqual([], os.listdir(self.store._scratch.descriptor))
        with self.assertRaises(InputRejected):
            result.read_at(0, 1)
        result.close()
        self.assertEqual(0, self.store._active)

    def test_parser_failure_simulated_by_consumer(self):
        # No parser exists: this tests cleanup on a downstream exception only.
        with self.assertRaisesRegex(RuntimeError, "synthetic parser failure"):
            with self.receive(io.BytesIO(SMALL)):
                raise RuntimeError("synthetic parser failure")
        self.assertEqual(0, self.store._active)

    def test_consumer_cancel_and_interruption_cleanup(self):
        for error in (KeyboardInterrupt(), InputRejected("INTERRUPTED")):
            with self.assertRaises(type(error)):
                with self.receive(io.BytesIO(SMALL)):
                    raise error
            self.assertEqual(0, self.store._active)

    def test_no_untrusted_metadata_or_authority_parameters(self):
        for name in ("filename", "content_type", "sha256", "object_id", "path", "evidence_id"):
            with self.subTest(name=name), self.assertRaises(TypeError):
                with self.receive(io.BytesIO(SMALL), **{name: "../../forged"}):
                    self.fail()
        # Spoofed headers and traversal-looking names remain exact raw bytes.
        content = b'Content-Type: application/pdf; name="../../escape.exe"\r\n\r\nraw'
        with self.receive(io.BytesIO(content)) as result:
            self.assertEqual(hashlib.sha256(content).hexdigest(), result.manifest["sha256"])

    def test_ids_and_manifest_ownership(self):
        with self.receive(io.BytesIO(SMALL)) as first:
            original = first.manifest
            altered = first.manifest
            altered["sha256"] = "0" * 64
            self.assertEqual(original, first.manifest)
            self.assertEqual("finalized_unreferenced", original["storage_state"])
            self.assertEqual("temporary_input", original["retention"])
            self.assertEqual("application_verified_bytes", first.evidence["trust"])
            with self.receive(io.BytesIO(SMALL)) as second:
                self.assertNotEqual(original["id"], second.manifest["id"])
                self.assertNotEqual(first.evidence["id"], second.evidence["id"])

    def test_invalid_application_scope_rejected_before_receipt(self):
        stream = CheckedStream(SMALL)
        with self.assertRaises(ContractError):
            with self.store.receive(stream, investigation_id="../forged", run_id=self.scope["run_id"]):
                self.fail()
        self.assertEqual([], stream.requests)

    def test_read_reference_bounds(self):
        with self.receive(io.BytesIO(SMALL)) as result:
            for offset, size in ((-1, 1), (0, 0), (0, 18), (True, 1), (9999, 1)):
                with self.subTest(offset=offset, size=size), self.assertRaises(InputRejected):
                    result.read_at(offset, size)
            self.assertEqual(b"", result.read_at(len(SMALL), 1))

    def test_concurrent_creation_capacity_and_unique_objects(self):
        barrier = threading.Barrier(4)
        def one(_):
            with self.receive(io.BytesIO(SMALL)) as result:
                barrier.wait(timeout=5)
                return result.manifest["id"]
        with ThreadPoolExecutor(max_workers=4) as executor:
            ids = list(executor.map(one, range(4)))
        self.assertEqual(4, len(set(ids)))
        self.assertEqual(0, self.store._active)

    def test_concurrent_object_limit_reserves_before_read(self):
        limits = replace(self.limits, concurrent_objects=1)
        with InputStore(limits, parent=self.parent.name) as store:
            with store.receive(io.BytesIO(SMALL), **self.scope):
                source = CheckedStream(SMALL)
                with self.assertRaises(InputRejected) as caught:
                    with store.receive(source, **self.scope):
                        self.fail()
                self.assertEqual("QUEUE_BUSY", caught.exception.code)
                self.assertEqual([], source.requests)

    def test_staging_quota_held_for_admitted_input(self):
        limits = replace(self.limits, staging_bytes=1024)
        with InputStore(limits, parent=self.parent.name) as store:
            with store.receive(io.BytesIO(SMALL), **self.scope):
                with self.assertRaises(InputRejected) as caught:
                    with store.receive(io.BytesIO(SMALL), **self.scope):
                        self.fail()
                self.assertEqual("UPLOAD_QUOTA", caught.exception.code)
            with store.receive(io.BytesIO(SMALL), **self.scope):
                pass

    def test_active_store_cannot_close(self):
        with self.receive(io.BytesIO(SMALL)):
            with self.assertRaises(InputRejected):
                self.store.close()

    def test_closed_store_rejects_new_work(self):
        self.store.close()
        self.store.close()
        with self.assertRaises(InputRejected):
            with self.receive(io.BytesIO(SMALL)):
                self.fail()

    def test_store_directory_removed(self):
        self.store.close()
        self.assertEqual([], os.listdir(self.parent.name))


class ConfigurationStorageTests(unittest.TestCase):
    def test_missing_configuration(self):
        with self.assertRaises(TypeError):
            InputLimits()
        with self.assertRaises(ValueError):
            InputStore(None, parent="/tmp")

    def test_invalid_limits_fail_closed(self):
        valid = InputLimits(1024, 17, 1000, 5000, 2, 2048)
        for field in vars(valid):
            for bad in (None, True, 0, -1, 1.2, "17"):
                with self.subTest(field=field, bad=bad), self.assertRaises(ValueError):
                    replace(valid, **{field: bad})
        for changes in ({"chunk_bytes": 262145}, {"maximum_bytes": 104857601},
                        {"idle_ms": 5001}, {"duration_ms": 3600001},
                        {"staging_bytes": 1023}, {"concurrent_objects": 1025}):
            with self.subTest(changes=changes), self.assertRaises(ValueError):
                replace(valid, **changes)

    def test_no_repository_storage_or_traversal(self):
        for parent in (REPOSITORY, REPOSITORY / "reports", Path("relative"), Path("/tmp/../tmp")):
            with self.subTest(parent=parent), self.assertRaises(InputRejected):
                ScratchDirectory(parent)

    def test_symlink_ancestor_rejected(self):
        with tempfile.TemporaryDirectory(dir="/tmp") as parent:
            link = Path(parent) / "link"
            link.symlink_to(parent, target_is_directory=True)
            with self.assertRaises(OSError):
                ScratchDirectory(link)

    def test_exclusive_creation_does_not_follow_leaf_symlink_or_overwrite(self):
        with tempfile.TemporaryDirectory(dir="/tmp") as parent:
            scratch = ScratchDirectory(parent)
            try:
                os.symlink("/nonexistent-pkday3-target", "fixed", dir_fd=scratch.descriptor)
                with patch("phishkeen_input.storage.secrets.token_hex", return_value="fixed"):
                    with self.assertRaises(FileExistsError):
                        scratch.create()
                info = os.stat("fixed", dir_fd=scratch.descriptor, follow_symlinks=False)
                self.assertTrue(stat.S_ISLNK(info.st_mode))
                os.unlink("fixed", dir_fd=scratch.descriptor)
                fd = os.open("fixed", os.O_CREAT | os.O_WRONLY | os.O_EXCL, 0o600, dir_fd=scratch.descriptor)
                os.close(fd)
                with patch("phishkeen_input.storage.secrets.token_hex", return_value="fixed"):
                    with self.assertRaises(FileExistsError):
                        scratch.create()
                os.unlink("fixed", dir_fd=scratch.descriptor)
            finally:
                scratch.close()

    def test_private_directory_permissions(self):
        scratch = ScratchDirectory("/tmp")
        try:
            self.assertEqual(0o700, stat.S_IMODE(os.fstat(scratch.descriptor).st_mode))
        finally:
            scratch.close()

    def test_windows_not_claimed_compatible(self):
        with patch("phishkeen_input.storage.sys.platform", "win32"):
            with self.assertRaises(InputRejected) as caught:
                ScratchDirectory("/tmp")
            self.assertEqual("UNSUPPORTED_INPUT", caught.exception.code)


if __name__ == "__main__":
    unittest.main()
