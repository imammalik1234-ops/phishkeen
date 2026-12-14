"""Private host-controller protocol v1. This is not a Docker API proxy."""
import hashlib
import hmac
import selectors
import socket
import struct
import time

from phishkeen_contracts.validation import canonical, load_json, require
from .channel import Channel


def mac(value, key):
    return hmac.new(key, b"PK-LIFECYCLE1\0" + canonical(value), hashlib.sha256).hexdigest()


def receive(channel):
    deadline = time.monotonic() + 10
    size = struct.unpack("!I", channel._read(4, deadline))[0]
    require(1 <= size <= 8192, "CONTROL_LIMIT")
    return load_json(channel._read(size, deadline), maximum=8192)


def send(channel, value):
    raw = canonical(value)
    require(len(raw) <= 8192, "CONTROL_LIMIT")
    view = memoryview(struct.pack("!I", len(raw)) + raw)
    deadline = time.monotonic() + 10
    while view:
        channel._wait(selectors.EVENT_WRITE, deadline)
        try: count = channel.sock.send(view)
        except BlockingIOError: continue
        require(count > 0, "CONTROL_DISCONNECTED")
        view = view[count:]


class ControllerClient:
    def __init__(self, path, key, epoch):
        self.path, self.key, self.epoch = str(path), key, epoch

    def request(self, operation, *, investigation_id=None, run_id=None, generation=None):
        with socket.socket(socket.AF_UNIX) as sock:
            sock.settimeout(10)
            sock.connect(self.path)
            channel = Channel(sock)
            challenge = receive(channel)
            require(set(challenge) == {"version", "nonce", "instance"} and challenge["version"] == 1
                    and len(challenge["nonce"]) == 64, "CONTROL_CHALLENGE")
            request = {**challenge, "operation": operation, "application_epoch": self.epoch,
                       "investigation_id": investigation_id, "run_id": run_id, "generation": generation}
            send(channel, request | {"auth": mac(request, self.key)})
            reply = receive(channel)
            auth = reply.pop("auth", "")
            require(hmac.compare_digest(mac(reply, self.key), auth), "CONTROL_AUTHENTICATION")
            require(reply["nonce"] == challenge["nonce"] and reply["instance"] == challenge["instance"], "CONTROL_REPLAY")
            require(reply["ok"], "WORKER_UNAVAILABLE")
            return reply["data"]
