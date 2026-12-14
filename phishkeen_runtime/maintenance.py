"""Finite offline maintenance; passphrases arrive through stdin, never arguments."""
import json
import os
from pathlib import Path
import struct
import sys

from phishkeen_app.backup import backup, restore
from phishkeen_contracts.validation import require


def main():
    os.umask(0o077)
    operation = sys.argv[1]
    if operation == "init":
        for name in ("/exchange", "/restore"):
            path = Path(name)
            if path.exists():
                os.chown(path, 0, 0); os.chmod(path, 0o700)
                child = path / "import.enc"
                if child.exists():
                    require(not child.is_symlink(), "MAINTENANCE_PATH")
                    os.chown(child, 0, 0); os.chmod(child, 0o600); os.chown(child, 10001, 20002)
                os.chown(path, 10001, 20002)
        return
    prefix = sys.stdin.buffer.read(4)
    require(len(prefix) == 4, "BACKUP_PASSPHRASE")
    size = struct.unpack("!I", prefix)[0]
    require(12 <= size <= 1024, "BACKUP_PASSPHRASE")
    password = sys.stdin.buffer.read(size)
    require(len(password) == size, "BACKUP_PASSPHRASE")
    if operation == "backup":
        result = backup(Path("/state"), Path("/exchange/export.enc"), password)
    elif operation == "restore":
        result = restore(Path("/exchange/import.enc"), Path("/restore/state"), password, current_state=Path("/state"))
    else: raise ValueError("MAINTENANCE_OPERATION")
    print(json.dumps(result))


if __name__ == "__main__":
    try: main()
    except Exception:
        print("MAINTENANCE_FAILED", file=sys.stderr)
        raise SystemExit(1) from None
