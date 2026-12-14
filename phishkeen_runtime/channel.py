"""Bounded v1 Unix IPC frames with absolute read/write deadlines."""
import hashlib
import hmac
import selectors
import socket
import struct
import time
import uuid

from phishkeen_contracts.ipc import (binary_frame, control_frame, decode_frame, sign, verify)
from phishkeen_contracts.validation import LIMITS, canonical, identifier, require, validate


class Channel:
    def __init__(self, sock, *, seconds=10, cancelled=lambda: False):
        require(sock.family == socket.AF_UNIX, "TRANSPORT_KIND")
        self.sock, self.seconds, self.cancelled = sock, seconds, cancelled
        self.sock.setblocking(False)

    def _wait(self, event, deadline):
        while True:
            if self.cancelled():
                raise InterruptedError("IPC_CANCELLED")
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise TimeoutError("IPC_DEADLINE")
            with selectors.DefaultSelector() as selector:
                selector.register(self.sock, event)
                if selector.select(min(0.05, remaining)):
                    return

    def _read(self, count, deadline):
        raw = bytearray()
        while len(raw) < count:
            self._wait(selectors.EVENT_READ, deadline)
            try:
                block = self.sock.recv(count - len(raw))
            except BlockingIOError:
                continue
            if not block:
                raise EOFError("IPC_DISCONNECTED")
            raw.extend(block)
        return bytes(raw)

    def receive(self, *, deadline=None):
        deadline = min(deadline or float("inf"), time.monotonic() + self.seconds)
        prefix = self._read(4, deadline)
        size = struct.unpack("!I", prefix)[0]
        require(1 <= size <= 262201, "FRAME_SIZE")
        kind = self._read(1, deadline)
        require(kind in {b"\0", b"\1"}, "FRAME_KIND")
        require((kind == b"\0" and size <= 65537) or (kind == b"\1" and size >= 58), "FRAME_SIZE")
        return prefix + kind + self._read(size - 1, deadline)

    def send(self, frame, *, deadline=None):
        decode_frame(frame)  # Also bounds outgoing frames.
        deadline = min(deadline or float("inf"), time.monotonic() + self.seconds)
        view = memoryview(frame)
        while view:
            self._wait(selectors.EVENT_WRITE, deadline)
            try:
                count = self.sock.send(view)
            except BlockingIOError:
                continue
            require(count > 0, "IPC_DISCONNECTED")
            view = view[count:]

    def ready(self, seconds=0):
        with selectors.DefaultSelector() as selector:
            selector.register(self.sock, selectors.EVENT_READ)
            return bool(selector.select(seconds))


class Peer:
    """One direction's sequence ledger, bound to trusted provisioned identity."""
    def __init__(self, channel, registration):
        self.channel, self.registration = channel, registration
        self.scope = None
        self.out_sequence = self.in_sequence = 0
        self.ids = set()

    def send(self, kind, payload):
        self.out_sequence += 1
        require(self.out_sequence <= LIMITS["control_messages"], "CONTROL_MESSAGE_LIMIT")
        inv, run, lease = self.scope or (None, None, None)
        message = {"schema_version": "1.0.0", "protocol_version": "1.0.0", "type": kind,
                   "message_id": identifier("message"), "application_epoch": self.registration.application_epoch,
                   "worker_generation": self.registration.worker_generation, "sequence": self.out_sequence,
                   "investigation_id": inv, "run_id": run, "lease_id": lease, "payload": payload, "auth_tag": "0" * 64}
        validate("WorkerMessage", message)
        frame = control_frame(message, self.registration.key)
        self.channel.send(frame)
        return sign(message, self.registration.key)

    def receive(self):
        frame = self.channel.receive()
        require(frame[4:5] == b"\0", "DIRECTION_OR_PHASE")
        message = decode_frame(frame)
        verify(message, self.registration.key)
        require(message["application_epoch"] == self.registration.application_epoch, "STALE_EPOCH")
        require(message["worker_generation"] == self.registration.worker_generation, "STALE_GENERATION")
        require(message["sequence"] == self.in_sequence + 1 and message["sequence"] <= LIMITS["control_messages"], "SEQUENCE")
        require(message["message_id"] not in self.ids, "DUPLICATE_MESSAGE_ID")
        require((message["investigation_id"], message["run_id"], message["lease_id"]) == (self.scope or (None, None, None)), "LEASE_SCOPE")
        self.in_sequence = message["sequence"]
        self.ids.add(message["message_id"])
        return message

    def binary_context(self):
        require(self.scope is not None, "LEASE_SCOPE")
        return canonical(dict(zip(("application_epoch", "worker_generation", "investigation_id", "run_id", "lease_id"),
                                  (self.registration.application_epoch, self.registration.worker_generation, *self.scope))))

    def send_binary(self, stream, offset, raw):
        self.channel.send(binary_frame(self, stream, offset, raw))

    def receive_binary(self, stream, offset):
        frame = self.channel.receive()
        require(frame[4:5] == b"\1", "DIRECTION_OR_PHASE")
        payload = decode_frame(frame)
        require(payload[:16] == uuid.UUID(stream[7:]).bytes, "STREAM_SCOPE")
        require(struct.unpack("!Q", payload[16:24])[0] == offset, "STREAM_OFFSET")
        data, tag = payload[24:-32], payload[-32:]
        expected = hmac.new(self.registration.key, b"PK-BIN1\0" + self.binary_context() + payload[:-32], hashlib.sha256).digest()
        require(hmac.compare_digest(tag, expected) and 0 < len(data) <= 262144, "AUTHENTICATION")
        return data
