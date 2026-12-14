"""Cancellable Linux Unix-socket stream for independently testable admission.

EOF means peer write shutdown; expected_bytes must still be supplied when known.
This is a local binary transport, not an HTTP request-body completion adapter.
It has one reader and does not own or close the caller's socket.
"""
import selectors
import socket
import time

from .limits import InputRejected


class CancellableSocketStream:
    def __init__(self, connection, *, idle_ms, duration_ms, cancelled=lambda: False, clock=time.monotonic):
        if connection.family != socket.AF_UNIX or not hasattr(socket, "MSG_DONTWAIT"):
            raise InputRejected("UNSUPPORTED_INPUT")
        if any(type(value) is not int or value < 1 for value in (idle_ms, duration_ms)):
            raise InputRejected("INVALID_REQUEST")
        self.connection, self.cancelled, self.clock = connection, cancelled, clock
        self.deadline = clock() + duration_ms / 1000
        self.idle_seconds = idle_ms / 1000
        self.last_progress = clock()

    def read(self, size):
        if type(size) is not int or not 1 <= size <= 262144:
            raise InputRejected("INVALID_REQUEST")
        with selectors.DefaultSelector() as selector:
            selector.register(self.connection, selectors.EVENT_READ)
            while True:
                if self.cancelled():
                    raise InputRejected("INTERRUPTED")
                remaining = min(self.deadline, self.last_progress + self.idle_seconds) - self.clock()
                if remaining <= 0:
                    raise TimeoutError("UPLOAD_TIMEOUT")
                if selector.select(min(0.02, remaining)):
                    try:
                        block = self.connection.recv(size, socket.MSG_DONTWAIT)
                    except BlockingIOError:
                        continue
                    if self.cancelled():
                        raise InputRejected("INTERRUPTED")
                    if self.clock() >= min(self.deadline, self.last_progress + self.idle_seconds):
                        raise TimeoutError("UPLOAD_TIMEOUT")
                    if block:
                        self.last_progress = self.clock()
                    return block
