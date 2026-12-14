"""Bounded synchronous admission, deliberately independent of email parsing.

A transport adapter must impose cancellable read deadlines and certify body
completion. These checks detect late returns but cannot interrupt blocking I/O.
EOF is completion only for a complete stream; expected_bytes detects truncation
when length is known and is never a substitute for actual-byte enforcement.
"""

from contextlib import contextmanager
import copy
import hashlib
import os
import threading
import time

from phishkeen_contracts.validation import identifier, validate

from .limits import InputLimits, InputRejected
from .storage import ScratchDirectory


class AdmittedInput:
    """App-owned bounded input reference; not a serializable worker capability.

    There is no path/fileno API. read_at is for controlled local tests/future
    application spoolers, never a mount or descriptor passed to a worker.
    """

    def __init__(self, store, descriptor, manifest, evidence):
        self._store = store
        self._descriptor = descriptor
        self._manifest = manifest
        self._evidence = evidence
        self._lock = threading.Lock()

    @property
    def manifest(self):
        return copy.deepcopy(self._manifest)

    @property
    def evidence(self):
        return copy.deepcopy(self._evidence)

    def read_at(self, offset, size):
        if (
            type(offset) is not int
            or type(size) is not int
            or offset < 0
            or size < 1
            or size > self._store.limits.chunk_bytes
            or offset > self._manifest["byte_length"]
        ):
            raise InputRejected("INVALID_REQUEST")
        with self._lock:
            if self._descriptor is None:
                raise InputRejected("INPUT_UNAVAILABLE")
            return os.pread(
                self._descriptor, min(size, self._manifest["byte_length"] - offset), offset
            )

    def close(self):
        with self._lock:
            if self._descriptor is not None:
                os.close(self._descriptor)
                self._descriptor = None
                self._store._release()


class InputStore:
    """Private, process-local staging with conservative capacity reservations.

    Capacity remains reserved until a successful admitted input is closed, so
    slow consumers cannot bypass the byte quota with repeated small uploads.
    Each caller must use receive as a context manager. No implicit retention.
    """

    def __init__(self, limits, *, parent, clock=time.monotonic):
        if not isinstance(limits, InputLimits):
            raise ValueError("INPUT_LIMITS_REQUIRED")
        self.limits = limits
        self._clock = clock
        self._lock = threading.Lock()
        self._active = 0
        self._closed = False
        try:
            self._scratch = ScratchDirectory(parent)
        except OSError:
            raise InputRejected("UPLOAD_QUOTA") from None

    def _reserve(self):
        with self._lock:
            if self._closed:
                raise InputRejected("STATE_CONFLICT")
            if self._active >= self.limits.concurrent_objects:
                raise InputRejected("QUEUE_BUSY")
            if (self._active + 1) * self.limits.maximum_bytes > self.limits.staging_bytes:
                raise InputRejected("UPLOAD_QUOTA")
            self._active += 1

    def _release(self):
        with self._lock:
            self._active -= 1

    def _check(self, started, last_progress, cancelled):
        if cancelled():
            raise InputRejected("INTERRUPTED")
        now = self._clock()
        if (
            (now - started) * 1000 >= self.limits.duration_ms
            or (now - last_progress) * 1000 >= self.limits.idle_ms
        ):
            raise InputRejected("UPLOAD_TIMEOUT")

    @contextmanager
    def receive(self, stream, *, investigation_id, run_id, expected_bytes=None, cancelled=lambda: False):
        # IDs come from trusted application code, never the submitted stream.
        validate("InvestigationId", investigation_id)
        validate("RunId", run_id)
        if expected_bytes is not None and (type(expected_bytes) is not int or expected_bytes < 0):
            raise InputRejected("INVALID_REQUEST")
        self._reserve()
        descriptor = None
        admitted = None
        try:
            try:
                descriptor = self._scratch.create()
                count = 0
                digest = hashlib.sha256()
                started = last_progress = self._clock()
                while True:
                    self._check(started, last_progress, cancelled)
                    # Read only one excess byte at the boundary; no draining.
                    requested = min(self.limits.chunk_bytes, self.limits.maximum_bytes - count + 1)
                    try:
                        chunk = stream.read(requested)
                    except TimeoutError:
                        raise InputRejected("UPLOAD_TIMEOUT") from None
                    except (OSError, EOFError):
                        raise InputRejected("UPLOAD_INCOMPLETE") from None
                    self._check(started, last_progress, cancelled)
                    if not isinstance(chunk, bytes) or len(chunk) > requested:
                        raise InputRejected("UPLOAD_INCOMPLETE")
                    if not chunk:
                        break
                    if count + len(chunk) > self.limits.maximum_bytes:
                        raise InputRejected("UPLOAD_TOO_LARGE")
                    if expected_bytes is not None and count + len(chunk) > expected_bytes:
                        raise InputRejected("UPLOAD_INCOMPLETE")
                    written = os.write(descriptor, chunk)
                    if written != len(chunk):
                        raise InputRejected("UPLOAD_QUOTA")
                    digest.update(chunk)
                    count += written
                    last_progress = self._clock()
                if count == 0:
                    raise InputRejected("INVALID_REQUEST")
                if expected_bytes is not None and count != expected_bytes:
                    raise InputRejected("UPLOAD_INCOMPLETE")
                self._check(started, last_progress, cancelled)
                os.fsync(descriptor)
                self._check(started, last_progress, cancelled)
                manifest = {
                    "schema_version": "1.0.0",
                    "id": identifier("object"),
                    "investigation_id": investigation_id,
                    "run_id": run_id,
                    "byte_length": count,
                    "sha256": digest.hexdigest(),
                    "representation": "raw_eml",
                    "character_length": None,
                    "retention": "temporary_input",
                    "storage_state": "finalized_unreferenced",
                }
                evidence = {
                    "schema_version": "1.0.0",
                    "id": identifier("evidence"),
                    "investigation_id": investigation_id,
                    "run_id": run_id,
                    "kind": "raw_eml",
                    "representation": "raw_eml",
                    "object_id": manifest["id"],
                    "sha256": manifest["sha256"],
                    "trust": "application_verified_bytes",
                    "parent_ids": [],
                    "locator": {"type": "message"},
                    "analyzer": None,
                    "limitations": ["Byte identity does not establish sender authenticity or safety."],
                }
                validate("ObjectManifest", manifest)
                validate("Evidence", evidence)
                admitted = AdmittedInput(self, descriptor, manifest, evidence)
            except OSError:
                raise InputRejected("UPLOAD_QUOTA") from None
            # Caller exceptions must propagate, while the finally still cleans.
            yield admitted
        finally:
            if admitted is not None:
                admitted.close()
            else:
                try:
                    if descriptor is not None:
                        os.close(descriptor)
                finally:
                    self._release()

    def close(self):
        with self._lock:
            if self._closed:
                return
            if self._active:
                raise InputRejected("STATE_CONFLICT")
            self._scratch.close()
            self._closed = True

    def __enter__(self):
        return self

    def __exit__(self, *_):
        self.close()
