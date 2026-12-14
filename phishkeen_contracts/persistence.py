"""Pure snapshot/restore invariants. No database, filesystem or backup engine."""
import hashlib
from .validation import ContractError, canonical, digest, require, unique, validate, validate_report, verify_object


class SnapshotLedger:
    def __init__(self): self._runs = {}

    def add(self, report):
        validate_report(report)
        frozen = canonical(report)
        key = report["run_id"]
        if key in self._runs:
            require(self._runs[key] == frozen, "IMMUTABLE_SNAPSHOT")
        else:
            self._runs[key] = frozen
        return self._runs[key]


def validate_backup_bytes(manifest, database_bytes, objects):
    validate("BackupManifest", manifest)
    require(digest({key:value for key,value in manifest.items() if key != "manifest_sha256"}) == manifest["manifest_sha256"], "BACKUP_MANIFEST_DIGEST")
    require(hashlib.sha256(database_bytes).hexdigest() == manifest["database_sha256"], "BACKUP_DATABASE_DIGEST")
    for key, material in unique(manifest["objects"]).items():
        require(material["retention"] not in {"temporary_input", "temporary_result"}, "BACKUP_TEMPORARY_OBJECT")
        require(material["storage_state"] == "available" and key in objects, "BACKUP_MISSING_OBJECT")
        verify_object(material, objects[key])
    # This verifies bytes only, not SQLite integrity/schema/FKs, encryption,
    # destination ACLs, deletion policy, or readiness to activate a restore.
    return True
