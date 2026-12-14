"""Finite Linux subprocess harness. This is not production container isolation."""
import os
from pathlib import Path
import selectors
import signal
import struct
import subprocess
import sys
import tempfile
import time

from phishkeen_contracts.validation import canonical

ROOT = Path(__file__).resolve().parents[1]


class WorkerFailure(ValueError):
    def __init__(self, code):
        self.code = code
        super().__init__(code)


def _run_command(command, chunks, *, maximum_output, duration_ms, parent,
                 cancelled=lambda: False, clock=time.monotonic):
    """Trusted test primitive; public parser entry point always uses a fixed command.

    Pipes are nonblocking, output is bounded as it arrives, both directions are
    serviced concurrently, and every exit path kills/reaps the owned process.
    No worker output is a path or executable instruction.
    """
    if not sys.platform.startswith("linux"):
        raise WorkerFailure("UNSUPPORTED_PLATFORM")
    deadline = clock() + duration_ms / 1000
    if cancelled():
        raise WorkerFailure("PARSER_CANCELLED")
    environment = {"PATH": os.defpath, "PYTHONPATH": str(ROOT), "PYTHONDONTWRITEBYTECODE": "1",
                   "PYTHONNOUSERSITE": "1", "PYTHONHASHSEED": "0", "LC_ALL": "C.UTF-8"}
    output = bytearray()
    iterator = iter(chunks)
    with tempfile.TemporaryDirectory(prefix="phishkeen-parser-", dir=parent) as scratch:
        process = subprocess.Popen(command, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                                   stderr=subprocess.DEVNULL, close_fds=True, start_new_session=True,
                                   cwd=scratch, env=environment)
        selector = selectors.DefaultSelector()
        pending = memoryview(b"")
        try:
            for stream, event in ((process.stdin, selectors.EVENT_WRITE),
                                  (process.stdout, selectors.EVENT_READ)):
                os.set_blocking(stream.fileno(), False)
                selector.register(stream, event)
            while selector.get_map():
                if cancelled():
                    raise WorkerFailure("PARSER_CANCELLED")
                remaining = deadline - clock()
                if remaining <= 0:
                    raise WorkerFailure("PARSER_TIMEOUT")
                for key, _ in selector.select(min(0.02, remaining)):
                    if key.fileobj is process.stdin:
                        if not pending:
                            try:
                                pending = memoryview(next(iterator))
                            except StopIteration:
                                selector.unregister(process.stdin)
                                process.stdin.close()
                                continue
                        try:
                            count = os.write(process.stdin.fileno(), pending)
                            pending = pending[count:]
                        except BlockingIOError:
                            pass
                        except BrokenPipeError:
                            raise WorkerFailure("PARSER_FAILURE") from None
                    else:
                        try:
                            block = os.read(process.stdout.fileno(), min(65536, maximum_output - len(output) + 1))
                        except BlockingIOError:
                            continue
                        if not block:
                            selector.unregister(process.stdout)
                            process.stdout.close()
                        elif len(output) + len(block) > maximum_output:
                            raise WorkerFailure("PARSER_OUTPUT_LIMIT")
                        else:
                            output.extend(block)
            while process.poll() is None:
                if cancelled():
                    raise WorkerFailure("PARSER_CANCELLED")
                if clock() >= deadline:
                    raise WorkerFailure("PARSER_TIMEOUT")
                # Bounded wait after EOF, rather than an uninterruptible wait().
                try:
                    process.wait(timeout=min(0.02, max(0.001, deadline - clock())))
                except subprocess.TimeoutExpired:
                    pass
            if process.returncode:
                raise WorkerFailure("PARSER_FAILURE")
            return bytes(output)
        finally:
            # Also kills descendants still in the owned session/process group.
            # Descendants deliberately creating a new session require containers.
            try:
                os.killpg(process.pid, signal.SIGKILL)
            except ProcessLookupError:
                pass
            process.wait(timeout=5)
            selector.close()
            for stream in (process.stdin, process.stdout):
                if not stream.closed:
                    stream.close()


def run_worker(admitted, policy, *, parent, cancelled=lambda: False):
    manifest = admitted.manifest
    request = canonical({"policy": policy.to_dict(), "input_bytes": manifest["byte_length"],
                         "input_sha256": manifest["sha256"]})

    def chunks():
        yield struct.pack("!I", len(request)) + request
        offset = 0
        while offset < manifest["byte_length"]:
            block = admitted.read_at(offset, min(65536, admitted._store.limits.chunk_bytes))
            if not block:
                raise WorkerFailure("INPUT_INTEGRITY")
            yield block
            offset += len(block)

    return _run_command([sys.executable, "-B", "-m", "phishkeen_parser.worker"], chunks(),
                        maximum_output=policy.transport_bytes, duration_ms=policy.analysis_ms,
                        parent=parent, cancelled=cancelled)
