"""Disposable bounded IPC; deliberately not the Day 2 production contract."""
import fcntl
import json
import os
import socket
import stat
import struct
import time
from pathlib import Path

MAX_FRAME = 4096
DEADLINE = 0.75


def exact(sock, count, deadline):
    data = bytearray()
    while len(data) < count:
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise TimeoutError("frame deadline")
        sock.settimeout(remaining)
        part = sock.recv(count - len(data))
        if not part:
            raise EOFError("truncated frame")
        data.extend(part)
    return bytes(data)


def receive(sock):
    deadline = time.monotonic() + DEADLINE
    size = struct.unpack("!I", exact(sock, 4, deadline))[0]
    if not 0 < size <= MAX_FRAME:
        raise ValueError("frame size")
    result = json.loads(exact(sock, size, deadline))
    if not isinstance(result, dict):
        raise ValueError("object required")
    return result


def send(sock, message):
    payload = json.dumps(message, separators=(",", ":")).encode()
    if len(payload) > MAX_FRAME:
        raise ValueError("frame size")
    sock.sendall(struct.pack("!I", len(payload)) + payload)


class OwnedEndpoint:
    def __init__(self, path, gid):
        self.path = Path(path)
        self.lock = open(str(path) + ".lock", "a")
        try:
            fcntl.flock(self.lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
            if self.path.exists() or self.path.is_symlink():
                metadata = self.path.lstat()
                if not stat.S_ISSOCK(metadata.st_mode) or metadata.st_uid != os.getuid():
                    raise RuntimeError("unexpected endpoint")
                probe = socket.socket(socket.AF_UNIX)
                probe.settimeout(DEADLINE)
                try:
                    probe.connect(str(path))
                except ConnectionRefusedError:
                    self.path.unlink()
                else:
                    raise RuntimeError("live endpoint")
                finally:
                    probe.close()
            self.socket = socket.socket(socket.AF_UNIX)
            self.socket.bind(str(path))
            os.chown(path, os.getuid(), gid)
            os.chmod(path, 0o660)
            self.socket.listen(8)
        except Exception:
            self.lock.close()
            raise

    def close(self):
        self.socket.close()
        self.path.unlink(missing_ok=True)
        self.lock.close()
