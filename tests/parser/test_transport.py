import io
from pathlib import Path
import socket
import tempfile
import threading
import time
import unittest

from phishkeen_input import InputLimits, InputRejected, InputStore
from phishkeen_input.transport import CancellableSocketStream
from phishkeen_contracts.validation import identifier


class TransportTests(unittest.TestCase):
    def setUp(self):
        self.left, self.right = socket.socketpair()
        self.addCleanup(self.left.close)
        self.addCleanup(self.right.close)

    def test_bounded_reads_and_certified_eof(self):
        self.right.sendall(b"original bytes")
        self.right.shutdown(socket.SHUT_WR)
        stream = CancellableSocketStream(self.left, idle_ms=500, duration_ms=1000)
        self.assertEqual(b"original", stream.read(8))
        self.assertEqual(b" bytes", stream.read(8))
        self.assertEqual(b"", stream.read(8))

    def test_stalled_read_actually_times_out(self):
        stream = CancellableSocketStream(self.left, idle_ms=40, duration_ms=1000)
        start = time.monotonic()
        with self.assertRaises(TimeoutError):
            stream.read(8)
        self.assertLess(time.monotonic() - start, 1)

    def test_cancellation_interrupts_actual_stalled_read(self):
        event = threading.Event()
        timer = threading.Timer(0.04, event.set)
        self.addCleanup(timer.cancel)
        stream = CancellableSocketStream(self.left, idle_ms=1000, duration_ms=2000, cancelled=event.is_set)
        timer.start()
        start = time.monotonic()
        with self.assertRaisesRegex(InputRejected, "INTERRUPTED"):
            stream.read(8)
        self.assertLess(time.monotonic() - start, 1)

    def test_absolute_deadline_survives_progress(self):
        now = [0.0]
        stream = CancellableSocketStream(self.left, idle_ms=1000, duration_ms=100, clock=lambda: now[0])
        self.right.sendall(b"a")
        self.assertEqual(b"a", stream.read(1))
        now[0] = 0.100
        self.right.sendall(b"b")
        with self.assertRaises(TimeoutError):
            stream.read(1)

    def test_transport_timeout_integrates_with_admission_cleanup(self):
        with tempfile.TemporaryDirectory(prefix="phishkeen-transport-tests-", dir="/tmp") as parent:
            with InputStore(InputLimits(100, 16, 500, 1000, 1, 100), parent=parent) as store:
                stream = CancellableSocketStream(self.left, idle_ms=30, duration_ms=1000)
                with self.assertRaisesRegex(InputRejected, "UPLOAD_TIMEOUT"):
                    with store.receive(stream, investigation_id=identifier("investigation"), run_id=identifier("run")):
                        self.fail("stalled upload admitted")
                self.assertEqual(0, store._active)
            self.assertEqual([], list(Path(parent).iterdir()))

    def test_truncated_peer_eof_is_rejected_by_admission(self):
        self.right.sendall(b"short")
        self.right.shutdown(socket.SHUT_WR)
        with tempfile.TemporaryDirectory(prefix="phishkeen-transport-tests-", dir="/tmp") as parent:
            with InputStore(InputLimits(100, 16, 500, 1000, 1, 100), parent=parent) as store:
                stream = CancellableSocketStream(self.left, idle_ms=500, duration_ms=1000)
                with self.assertRaisesRegex(InputRejected, "UPLOAD_INCOMPLETE"):
                    with store.receive(stream, investigation_id=identifier("investigation"),
                                       run_id=identifier("run"), expected_bytes=20):
                        self.fail("truncated upload admitted")

    def test_unbounded_read_request_refused(self):
        stream = CancellableSocketStream(self.left, idle_ms=100, duration_ms=100)
        for size in (0, -1, 262145, True):
            with self.subTest(size=size), self.assertRaises(InputRejected):
                stream.read(size)
