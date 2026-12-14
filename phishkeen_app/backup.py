"""Offline, authenticated encrypted backups. Restore never overwrites an installation."""
from io import BytesIO
import hashlib
import json
import os
from pathlib import Path
import secrets
import sqlite3
import tempfile
import zipfile

from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.scrypt import Scrypt

from phishkeen_contracts.persistence import validate_backup_bytes
from phishkeen_contracts.validation import canonical, digest, require, validate_report
from .config import utc
from .storage import Store

MAGIC = b"PKBACKUP1\0"
MAXIMUM = 268435456


def key(password, salt):
    require(isinstance(password, bytes) and 12 <= len(password) <= 1024, "BACKUP_PASSPHRASE")
    return Scrypt(salt=salt, length=32, n=32768, r=8, p=1).derive(password)


def backup(state, destination, password):
    destination = Path(destination)
    require(destination.is_absolute() and not destination.exists(), "INVALID_REQUEST")
    require(destination.parent.stat().st_mode & 0o077 == 0, "STATE_PERMISSIONS")
    # Store's lifetime flock requires the application to be stopped first.
    store = Store(state)
    try:
        store.reconcile()
        with tempfile.TemporaryDirectory(prefix="pk-backup-", dir="/tmp") as directory:
            database_path = Path(directory) / "snapshot.sqlite3"
            connection = sqlite3.connect(database_path)
            try:
                with store.lock:
                    store.db.backup(connection)
                require(connection.execute("PRAGMA integrity_check").fetchone()[0] == "ok", "BACKUP_DATABASE")
                require(not list(connection.execute("PRAGMA foreign_key_check")), "BACKUP_DATABASE")
                objects = [json.loads(r[0]) for r in connection.execute("SELECT manifest FROM objects WHERE state='available'")]
                objects = [o for o in objects if o["retention"] not in {"temporary_input", "temporary_result"}]
            finally:
                connection.close()
            database = database_path.read_bytes()
            materials = {o["id"]: store.read_object(o) for o in objects}
            require(len(database) + sum(map(len, materials.values())) <= MAXIMUM - 1048576, "BACKUP_LIMIT")
            manifest = {"schema_version": "1.0.0", "created_at": utc(), "database_sha256": hashlib.sha256(database).hexdigest(),
                        "database_schema_version": "1.0.0", "objects": objects, "manifest_sha256": "0" * 64,
                        "encrypted_destination": True, "automatic_external_backup": False}
            manifest["manifest_sha256"] = digest({k:v for k,v in manifest.items() if k != "manifest_sha256"})
            validate_backup_bytes(manifest, database, materials)
            archive = BytesIO()
            with zipfile.ZipFile(archive, "w", compression=zipfile.ZIP_STORED) as output:
                output.writestr("manifest.json", canonical(manifest))
                output.writestr("database", database)
                for name, raw in materials.items():
                    output.writestr(name, raw)
            require(archive.tell() <= MAXIMUM, "BACKUP_LIMIT")
            salt, nonce = secrets.token_bytes(16), secrets.token_bytes(12)
            header = MAGIC + salt + nonce
            encrypted = header + AESGCM(key(password, salt)).encrypt(nonce, archive.getvalue(), header)
            temporary = destination.with_name(".backup-" + secrets.token_hex(16))
            fd = os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
            try:
                with os.fdopen(fd, "wb") as stream:
                    stream.write(encrypted)
                    stream.flush()
                    os.fsync(stream.fileno())
                os.link(temporary, destination, follow_symlinks=False)
                parent = os.open(destination.parent, os.O_RDONLY | os.O_DIRECTORY)
                try: os.fsync(parent)
                finally: os.close(parent)
            finally:
                temporary.unlink(missing_ok=True)
            return {"objects": len(objects), "encrypted_bytes": len(encrypted), "manifest_sha256": manifest["manifest_sha256"]}
    finally:
        store.close()


def restore(source, destination, password, *, current_state=None, new_install=False):
    destination, source = Path(destination), Path(source)
    require(destination.is_absolute() and not destination.exists(), "STATE_CONFLICT")
    require(current_state is not None or new_install, "RESTORE_TOMBSTONES_REQUIRED")
    require(source.stat().st_size <= MAXIMUM + 1024, "BACKUP_LIMIT")
    encrypted = source.read_bytes()
    require(encrypted.startswith(MAGIC) and len(encrypted) >= len(MAGIC) + 44, "BACKUP_FORMAT")
    header_length = len(MAGIC) + 28
    header, salt, nonce = encrypted[:header_length], encrypted[len(MAGIC):len(MAGIC)+16], encrypted[len(MAGIC)+16:header_length]
    try:
        plaintext = AESGCM(key(password, salt)).decrypt(nonce, encrypted[header_length:], header)
    except Exception:
        raise ValueError("BACKUP_AUTHENTICATION") from None
    with zipfile.ZipFile(BytesIO(plaintext)) as archive:
        names = archive.namelist()
        require(len(names) == len(set(names)) and len(names) <= 1026, "BACKUP_FORMAT")
        require(sum(x.file_size for x in archive.infolist()) <= MAXIMUM, "BACKUP_LIMIT")
        manifest = json.loads(archive.read("manifest.json"))
        database = archive.read("database")
        materials = {obj["id"]: archive.read(obj["id"]) for obj in manifest["objects"]}
        require(set(names) == {"manifest.json", "database", *materials}, "BACKUP_FORMAT")
        validate_backup_bytes(manifest, database, materials)
    tombstones = []
    if current_state is not None:
        current = Store(current_state)
        try:
            tombstones = [r[0] for r in current.db.execute("SELECT id FROM investigations WHERE hidden=1 OR expires_at<=?", (utc(),))]
        finally:
            current.close()
    destination.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix=".restore-", dir=destination.parent) as directory:
        stage = Path(directory) / "state"
        stage.mkdir(mode=0o700)
        fd = os.open(stage / "phishkeen.sqlite3", os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(fd, "wb") as stream:
            stream.write(database)
            stream.flush()
            os.fsync(stream.fileno())
        store = Store(stage)
        try:
            require(store.db.execute("PRAGMA integrity_check").fetchone()[0] == "ok", "BACKUP_DATABASE")
            require(not list(store.db.execute("PRAGMA foreign_key_check")), "BACKUP_DATABASE")
            expected = {json.loads(r[0])["id"]: json.loads(r[0]) for r in store.db.execute("SELECT manifest FROM objects WHERE state='available'")
                        if json.loads(r[0])["retention"] not in {"temporary_input", "temporary_result"}}
            require(expected == {o["id"]:o for o in manifest["objects"]}, "BACKUP_OBJECT_CATALOG")
            for row in store.db.execute("SELECT payload FROM snapshots"):
                validate_report(json.loads(row[0]))
            for name, raw in materials.items():
                store.put(name, [raw])
                store.read_object(expected[name])
            for inv_id in tombstones:
                if store.db.execute("SELECT id FROM investigations WHERE id=?", (inv_id,)).fetchone():
                    store.delete(inv_id)
            store.reconcile()
            # Session credentials are process-local; epochs are generated only at new application startup.
            for filename in ("pairing.code", "session.key"):
                (stage / filename).unlink(missing_ok=True)
        finally:
            store.close()
        require(not destination.exists(), "STATE_CONFLICT")
        stage.rename(destination)
        parent = os.open(destination.parent, os.O_RDONLY | os.O_DIRECTORY)
        try: os.fsync(parent)
        finally: os.close(parent)
    return {"objects_verified": len(materials), "tombstones_applied": len(tombstones), "activated": False}
