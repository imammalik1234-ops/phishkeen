import hashlib
import io
from pathlib import Path
import struct
import sys
import tempfile
import threading
import time
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from phishkeen_contracts.validation import canonical
from phishkeen_parser.contracts import decode_bundle
from phishkeen_parser.policy import ParserPolicy
from phishkeen_parser.supervisor import _run_command, WorkerFailure
from phishkeen_parser import worker
from samples import SIMPLE


class SupervisorTests(unittest.TestCase):
    def setUp(self):
        self.scratch = tempfile.TemporaryDirectory(prefix="phishkeen-supervisor-tests-", dir="/tmp")
        self.addCleanup(self.scratch.cleanup)

    def run_code(self, code, *, maximum=4096, duration=5000, cancelled=lambda: False):
        return _run_command([sys.executable, "-B", "-c", code], [], maximum_output=maximum,
                            duration_ms=duration, parent=self.scratch.name, cancelled=cancelled)

    def assert_clean(self):
        self.assertEqual([], list(Path(self.scratch.name).iterdir()))

    def test_fixed_bounded_io(self):
        self.assertEqual(b"synthetic\n", self.run_code("print('synthetic')"))
        self.assert_clean()

    def test_actual_hung_process_killed_and_reaped(self):
        start = time.monotonic()
        with self.assertRaisesRegex(WorkerFailure, "PARSER_TIMEOUT"):
            self.run_code("import time; time.sleep(60)", duration=100)
        self.assertLess(time.monotonic() - start, 2)
        self.assert_clean()

    def test_output_flood_rejected_while_arriving(self):
        with self.assertRaisesRegex(WorkerFailure, "PARSER_OUTPUT_LIMIT"):
            self.run_code("import os; os.write(1, b'x' * 1000000)", maximum=1000)
        self.assert_clean()

    def test_cancellation_kills_actual_process(self):
        event = threading.Event()
        timer = threading.Timer(0.05, event.set)
        self.addCleanup(timer.cancel)
        timer.start()
        start = time.monotonic()
        with self.assertRaisesRegex(WorkerFailure, "PARSER_CANCELLED"):
            self.run_code("import time; time.sleep(60)", cancelled=event.is_set)
        self.assertLess(time.monotonic() - start, 2)
        self.assert_clean()

    def test_memory_limit_backstop_is_effective_in_real_process(self):
        code = ("from phishkeen_parser.worker import apply_process_limits\n"
                "from phishkeen_parser.policy import ParserPolicy\n"
                "apply_process_limits(ParserPolicy(memory_bytes=67108864))\n"
                "try:\n bytearray(134217728)\nexcept MemoryError:\n print('MEMORY_LIMITED')\n")
        self.assertEqual(b"MEMORY_LIMITED\n", self.run_code(code))
        self.assert_clean()

    def test_real_process_exception_is_safe_failure(self):
        with self.assertRaisesRegex(WorkerFailure, "PARSER_FAILURE"):
            self.run_code("raise RuntimeError('must not be exposed')")
        self.assert_clean()

    def test_timeout_terminates_descendants_in_owned_process_group(self):
        witness = Path(self.scratch.name) / "child-pid"
        code = ("import subprocess, sys, time\n"
                "child = subprocess.Popen([sys.executable, '-c', 'import time; time.sleep(60)'])\n"
                "with open(sys.argv[1], 'w') as stream: stream.write(str(child.pid))\n"
                "time.sleep(60)\n")
        with self.assertRaisesRegex(WorkerFailure, "PARSER_TIMEOUT"):
            _run_command([sys.executable, "-B", "-c", code, str(witness)], [], maximum_output=100,
                         duration_ms=1000, parent=self.scratch.name)
        self.assertTrue(witness.exists(), "child did not start; containment was not exercised")
        pid = int(witness.read_text())
        status = Path(f"/proc/{pid}/stat")
        if status.exists():
            self.assertEqual("Z", status.read_text().split(")", 1)[1].split()[0], "descendant still running")
        witness.unlink()
        self.assert_clean()

    def test_parser_exceptions_and_memory_errors_have_explicit_inventory(self):
        policy = ParserPolicy()
        request = canonical({"policy": policy.to_dict(), "input_bytes": len(SIMPLE),
                             "input_sha256": hashlib.sha256(SIMPLE).hexdigest()})
        for error, reason in ((RuntimeError("private source detail"), "parser_exception"),
                              (MemoryError(), "parser_memory_limit")):
            output = io.BytesIO()
            source = io.BytesIO(struct.pack("!I", len(request)) + request + SIMPLE)
            with self.subTest(reason=reason), patch.object(worker, "apply_process_limits"), \
                    patch.object(worker, "parse_email", side_effect=error), \
                    patch.object(worker.sys, "stdin", SimpleNamespace(buffer=source)), \
                    patch.object(worker.sys, "stdout", SimpleNamespace(buffer=output)):
                self.assertEqual(0, worker.main())
            message, parts, _ = decode_bundle(output.getvalue(), policy,
                                              input_sha256=hashlib.sha256(SIMPLE).hexdigest(), input_bytes=len(SIMPLE))
            self.assertEqual("failed", message["outcome"])
            self.assertEqual([reason], message["reasons"])
            self.assertEqual([], parts)
            self.assertNotIn(b"private source detail", output.getvalue())
