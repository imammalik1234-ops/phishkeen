"""Finite trusted volume initializer. Receives key material exclusively on stdin."""
import os
from pathlib import Path
import struct
import sys

from phishkeen_contracts.validation import load_json, require


def main():
    os.umask(0o077)
    prefix = sys.stdin.buffer.read(4)
    require(len(prefix) == 4, "PROVISIONING")
    length = struct.unpack("!I", prefix)[0]
    require(1 <= length <= 4096, "PROVISIONING")
    value = load_json(sys.stdin.buffer.read(length), maximum=4096)
    require(set(value) == {"key"}, "PROVISIONING")
    key = bytes.fromhex(value["key"])
    require(len(key) == 32, "KEY_STRENGTH")
    directories = (("http",10001,20001,0o750), ("ipc",10001,20002,0o750),
                                ("state",10001,20002,0o700), ("control",0,0,0o755),
                                ("credentials",10001,20002,0o700), ("host",0,0,0o700))
    for name, uid, gid, mode in directories:
        os.chown("/" + name, 0, 0)
        os.chmod("/" + name, mode)
    for name, uid, gid, mode in (("/credentials/control.key",10001,20002,0o400), ("/host/control.key",0,0,0o600)):
        path = Path(name)
        if path.exists():
            require(not path.is_symlink(), "KEY_MISMATCH")
            os.chown(path, 0, 0)
            require(not path.is_symlink() and path.read_bytes() == key, "KEY_MISMATCH")
        else:
            fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, mode)
            with os.fdopen(fd, "wb") as stream:
                stream.write(key); stream.flush(); os.fsync(stream.fileno())
        os.chmod(path, mode)
        os.chown(path, uid, gid)
    os.chmod("/credentials", 0o500)
    for name, uid, gid, mode in directories:
        os.chown("/" + name, uid, gid)


if __name__ == "__main__":
    main()
