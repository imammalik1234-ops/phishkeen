"""Linux descriptor-relative staging, with no worker-selected paths.

Files are created exclusively in a private directory and immediately unlinked.
Only an app-owned descriptor survives. This intentionally provides no restart
recovery, durable object publication, or preservation facility.
"""

import os
from pathlib import Path
import secrets
import stat
import sys

from .limits import InputRejected


REPOSITORY = Path(__file__).resolve().parents[1]


def open_parent(path):
    """Walk trusted configured ancestors without following any symlink."""
    if not sys.platform.startswith("linux"):
        raise InputRejected("UNSUPPORTED_INPUT")
    path = Path(path)
    if not path.is_absolute() or ".." in path.parts:
        raise InputRejected("INVALID_REQUEST")
    resolved = path.resolve()
    # Reject repository ancestors too: a stage root must not enclose the repo.
    if resolved == REPOSITORY or REPOSITORY in resolved.parents or resolved in REPOSITORY.parents:
        raise InputRejected("INVALID_REQUEST")
    flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC
    descriptor = os.open("/", flags)
    try:
        for part in path.parts[1:]:
            next_descriptor = os.open(part, flags, dir_fd=descriptor)
            os.close(descriptor)
            descriptor = next_descriptor
        info = os.fstat(descriptor)
        # A shared temp parent must be sticky; an app-owned parent private.
        private = info.st_uid == os.geteuid() and not info.st_mode & 0o077
        shared_temp = info.st_uid in (0, os.geteuid()) and info.st_mode & stat.S_ISVTX
        if not (private or shared_temp):
            raise InputRejected("INVALID_REQUEST")
        return descriptor
    except BaseException:
        os.close(descriptor)
        raise


class ScratchDirectory:
    def __init__(self, parent):
        self.parent = open_parent(parent)
        self.name = "phishkeen-input-" + secrets.token_hex(16)
        self.descriptor = None
        created = False
        try:
            os.mkdir(self.name, 0o700, dir_fd=self.parent)
            created = True
            self.descriptor = os.open(
                self.name,
                os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC,
                dir_fd=self.parent,
            )
            info = os.fstat(self.descriptor)
            if info.st_uid != os.geteuid() or stat.S_IMODE(info.st_mode) != 0o700:
                raise InputRejected("INVALID_REQUEST")
        except BaseException:
            if self.descriptor is not None:
                os.close(self.descriptor)
            if created:
                os.rmdir(self.name, dir_fd=self.parent)
            os.close(self.parent)
            raise

    def create(self):
        # Exclusive creation fails closed on collision, including a symlink.
        name = secrets.token_hex(32)
        descriptor = os.open(
            name,
            os.O_RDWR | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC,
            0o600,
            dir_fd=self.descriptor,
        )
        try:
            os.unlink(name, dir_fd=self.descriptor)
            info = os.fstat(descriptor)
            if (
                not stat.S_ISREG(info.st_mode)
                or info.st_uid != os.geteuid()
                or stat.S_IMODE(info.st_mode) != 0o600
                or info.st_nlink != 0
            ):
                raise InputRejected("INVALID_REQUEST")
            return descriptor
        except BaseException:
            try:
                os.close(descriptor)
            finally:
                try:
                    os.unlink(name, dir_fd=self.descriptor)
                except FileNotFoundError:
                    pass
            # Persistent unlink failure propagates; store.close also refuses
            # a nonempty root. Do not silently claim successful cleanup.
            raise

    def close(self):
        if self.descriptor is not None:
            # Empty-directory-only removal: no recursive traversal or symlink use.
            os.rmdir(self.name, dir_fd=self.parent)
            os.close(self.descriptor)
            os.close(self.parent)
            self.descriptor = None
