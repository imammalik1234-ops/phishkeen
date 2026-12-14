import socket
import struct
import threading
import time
import unittest

from phishkeen_contracts.ipc import Registration, control_frame
from phishkeen_contracts.validation import ContractError, identifier
from phishkeen_runtime.channel import Channel, Peer


class ChannelTests(unittest.TestCase):
    def setUp(self):
        self.left, self.right = socket.socketpair()
        self.addCleanup(self.left.close)
        self.addCleanup(self.right.close)
        self.registration = Registration(identifier("epoch"), identifier("generation"), "sha256:" + "a" * 64,
                                         "synthetic-key", bytes(range(32)))
        self.sender = Peer(Channel(self.left, seconds=0.2), self.registration)
        self.receiver = Peer(Channel(self.right, seconds=0.2), self.registration)

    def test_authenticated_handshake_frame(self):
        sent = self.sender.send("challenge", {"nonce": "b" * 64, "supported_versions": ["1.0.0"]})
        self.assertEqual(self.receiver.receive(), sent)

    def test_control_oversize_rejected_before_body(self):
        self.left.sendall(struct.pack("!I", 65538) + b"\0")
        with self.assertRaises(ContractError):
            self.receiver.channel.receive()

    def test_absolute_frame_deadline_not_refreshed_by_trickle(self):
        self.left.sendall(struct.pack("!I", 10) + b"\0a")
        started = time.monotonic()
        with self.assertRaises(TimeoutError):
            self.receiver.channel.receive()
        self.assertLess(time.monotonic() - started, 0.5)

    def test_authentication_sequence_and_generation_rejected(self):
        sent = self.sender.send("challenge", {"nonce": "b" * 64, "supported_versions": ["1.0.0"]})
        self.receiver.receive()
        self.sender.channel.send(control_frame(sent, self.registration.key))
        with self.assertRaises(ContractError):
            self.receiver.receive()

    def test_bad_authentication(self):
        sent = self.sender.send("challenge", {"nonce": "b" * 64, "supported_versions": ["1.0.0"]})
        self.receiver.receive()
        sent["sequence"] = 2
        self.sender.channel.send(control_frame(sent, b"x" * 32))
        with self.assertRaises(ContractError):
            self.receiver.receive()

    def test_scoped_binary_integrity_and_offset(self):
        scope = (identifier("investigation"), identifier("run"), identifier("lease"))
        self.sender.scope = self.receiver.scope = scope
        stream = identifier("stream")
        self.sender.send_binary(stream, 0, b"inert fixture")
        self.assertEqual(self.receiver.receive_binary(stream, 0), b"inert fixture")
        self.sender.send_binary(stream, 0, b"inert fixture")
        with self.assertRaises(ContractError):
            self.receiver.receive_binary(stream, 12)

    def test_cross_run_binary_fails_authentication(self):
        self.sender.scope = (identifier("investigation"), identifier("run"), identifier("lease"))
        self.receiver.scope = (identifier("investigation"), identifier("run"), identifier("lease"))
        stream = identifier("stream")
        self.sender.send_binary(stream, 0, b"inert fixture")
        with self.assertRaises(ContractError):
            self.receiver.receive_binary(stream, 0)

    def test_truncated_frame(self):
        self.left.sendall(struct.pack("!I", 10) + b"\0a")
        self.left.shutdown(socket.SHUT_WR)
        with self.assertRaises(EOFError):
            self.receiver.channel.receive()

    def test_cancel_interrupts_blocked_read(self):
        cancel = threading.Event()
        self.receiver.channel.cancelled = cancel.is_set
        timer = threading.Timer(0.02, cancel.set)
        timer.start()
        self.addCleanup(timer.join)
        with self.assertRaises(InterruptedError):
            self.receiver.channel.receive()
