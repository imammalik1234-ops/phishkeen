"""SQLite + application-owned objects. No worker-selected path is accepted."""
from contextlib import contextmanager
from datetime import datetime, timedelta, timezone
import fcntl
import hashlib
import json
import os
from pathlib import Path
import secrets
import sqlite3
import stat
import threading

from phishkeen_contracts.lifecycle import transition, TERMINAL
from phishkeen_contracts.validation import (ContractError, canonical, identifier, require, validate,
                                           validate_manifest, validate_report, validate_run, verify_object)
from .config import utc


def after_days(days):
    return (datetime.now(timezone.utc) + timedelta(days=days)).isoformat().replace("+00:00", "Z")


SCHEMA = """
CREATE TABLE IF NOT EXISTS schema_version(version TEXT PRIMARY KEY CHECK(version='1.0.0'));
CREATE TABLE IF NOT EXISTS investigations(id TEXT PRIMARY KEY,payload BLOB NOT NULL,hidden INTEGER NOT NULL DEFAULT 0,
 saved_at TEXT,expires_at TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS runs(id TEXT PRIMARY KEY,investigation_id TEXT NOT NULL REFERENCES investigations(id),
 state TEXT NOT NULL,payload BLOB NOT NULL);
CREATE INDEX IF NOT EXISTS run_investigation ON runs(investigation_id);
CREATE TABLE IF NOT EXISTS objects(id TEXT PRIMARY KEY,run_id TEXT NOT NULL REFERENCES runs(id),
 manifest BLOB NOT NULL,state TEXT NOT NULL);
CREATE INDEX IF NOT EXISTS object_run ON objects(run_id);
CREATE TABLE IF NOT EXISTS evidence(id TEXT PRIMARY KEY,run_id TEXT NOT NULL REFERENCES runs(id),
 object_id TEXT NOT NULL REFERENCES objects(id),payload BLOB NOT NULL);
CREATE TABLE IF NOT EXISTS edges(run_id TEXT NOT NULL REFERENCES runs(id),parent_id TEXT NOT NULL REFERENCES evidence(id),
 child_id TEXT NOT NULL REFERENCES evidence(id),payload BLOB NOT NULL,PRIMARY KEY(parent_id,child_id));
CREATE TABLE IF NOT EXISTS findings(id TEXT PRIMARY KEY,run_id TEXT NOT NULL REFERENCES runs(id),payload BLOB NOT NULL);
CREATE TABLE IF NOT EXISTS coverage(run_id TEXT NOT NULL REFERENCES runs(id),target_id TEXT NOT NULL,
 analyzer TEXT NOT NULL,payload BLOB NOT NULL,PRIMARY KEY(run_id,target_id,analyzer));
CREATE TABLE IF NOT EXISTS snapshots(id TEXT PRIMARY KEY,run_id TEXT NOT NULL UNIQUE REFERENCES runs(id),
 sha256 TEXT NOT NULL,payload BLOB NOT NULL);
CREATE TABLE IF NOT EXISTS settings(id INTEGER PRIMARY KEY CHECK(id=1),payload BLOB NOT NULL);
CREATE TABLE IF NOT EXISTS deletion_tasks(id TEXT PRIMARY KEY,investigation_id TEXT NOT NULL REFERENCES investigations(id),
 payload BLOB NOT NULL);
CREATE INDEX IF NOT EXISTS deletion_investigation ON deletion_tasks(investigation_id);
CREATE TABLE IF NOT EXISTS object_expiry(id TEXT PRIMARY KEY REFERENCES objects(id),expires_at TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS preservation_policy(investigation_id TEXT PRIMARY KEY REFERENCES investigations(id),expires_at TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS diagnostics(id TEXT PRIMARY KEY,code TEXT NOT NULL,created_at TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS configurations(sha256 TEXT PRIMARY KEY,payload BLOB NOT NULL);
"""


class Store:
    def __init__(self, root):
        self.root = Path(root)
        require(self.root.is_absolute() and not self.root.is_symlink(), "INVALID_REQUEST")
        self.root.mkdir(mode=0o700, parents=True, exist_ok=True)
        require(stat.S_IMODE(self.root.stat().st_mode) & 0o077 == 0, "STATE_PERMISSIONS")
        lockfd = os.open(self.root / "owner.lock", os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW, 0o600)
        self.lockfile = os.fdopen(lockfd, "a+b")
        try:
            fcntl.flock(self.lockfile, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except OSError:
            self.lockfile.close()
            raise ContractError("STATE_CONFLICT") from None
        self.objects = self.root / "objects"
        self.objects.mkdir(mode=0o700, exist_ok=True)
        require(not self.objects.is_symlink(), "STATE_PERMISSIONS")
        self.dirfd = os.open(self.objects, os.O_DIRECTORY | os.O_RDONLY | os.O_NOFOLLOW)
        database = self.root / "phishkeen.sqlite3"
        require(not database.is_symlink(), "STATE_PERMISSIONS")
        fd = os.open(database, os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW, 0o600)
        os.fchmod(fd, 0o600)
        os.close(fd)
        self.db = sqlite3.connect(self.root / "phishkeen.sqlite3", check_same_thread=False, isolation_level=None)
        self.db.row_factory = sqlite3.Row
        self.lock = threading.RLock()
        for pragma in ("foreign_keys=ON", "journal_mode=DELETE", "synchronous=EXTRA", "busy_timeout=5000",
                       "secure_delete=ON", "trusted_schema=OFF"):
            self.db.execute("PRAGMA " + pragma)
        if self.db.execute("SELECT name FROM sqlite_master WHERE type='table' AND name='schema_version'").fetchone():
            require([r[0] for r in self.db.execute("SELECT version FROM schema_version")] == ["1.0.0"], "VERSION_INCOMPATIBLE")
        self.db.executescript("BEGIN IMMEDIATE;\n" + SCHEMA + "\nINSERT OR IGNORE INTO schema_version VALUES ('1.0.0');\nCOMMIT;")
        self.db.execute("INSERT OR IGNORE INTO preservation_policy SELECT r.investigation_id,MIN(e.expires_at) "
                        "FROM object_expiry e JOIN objects o ON o.id=e.id JOIN runs r ON r.id=o.run_id GROUP BY r.investigation_id")
        require([r[0] for r in self.db.execute("SELECT version FROM schema_version")] == ["1.0.0"], "VERSION_INCOMPATIBLE")
        self.db.execute("INSERT OR IGNORE INTO settings VALUES(1,?)", (canonical({"schema_version": "1.0.0",
            "revision": 0, "saved_report_retention_days": 30, "preserved_evidence_retention_days": None,
            "default_preserve_evidence": False, "external_enrichment": False}),))

    @contextmanager
    def tx(self):
        with self.lock:
            self.db.execute("BEGIN IMMEDIATE")
            try:
                yield self.db
                self.db.execute("COMMIT")
            except BaseException:
                self.db.execute("ROLLBACK")
                raise

    def close(self):
        self.db.close()
        os.close(self.dirfd)
        self.lockfile.close()

    def settings(self):
        with self.lock:
            return json.loads(self.db.execute("SELECT payload FROM settings WHERE id=1").fetchone()[0])

    def patch_settings(self, patch):
        validate("SettingsPatch", patch)
        require(len(patch) > 2, "INVALID_REQUEST")
        with self.tx() as db:
            settings = json.loads(db.execute("SELECT payload FROM settings WHERE id=1").fetchone()[0])
            require(settings["revision"] == patch["expected_revision"], "STATE_CONFLICT")
            settings.update({k: v for k, v in patch.items() if k not in {"schema_version", "expected_revision"}})
            settings["revision"] += 1
            validate("Settings", settings)
            require(not settings["default_preserve_evidence"] or settings["preserved_evidence_retention_days"] is not None, "STATE_CONFLICT")
            db.execute("UPDATE settings SET payload=? WHERE id=1", (canonical(settings),))
        return settings

    def create(self, request, manifest, epoch):
        validate("CreateRequest", request)
        validate_manifest(manifest)
        validate("EpochId", epoch)
        require(request["profile_id"] == manifest["profile_id"], "INVALID_REQUEST")
        settings = self.settings()
        require(not request["preserve_evidence"] or settings["preserved_evidence_retention_days"] is not None,
                "STATE_CONFLICT")
        inv_id, run_id, now = identifier("investigation"), identifier("run"), utc()
        inv = {"schema_version": "1.0.0", "id": inv_id, "input_kind": "eml", "created_at": now,
               "preserve_evidence": request["preserve_evidence"], "status": "awaiting_input",
               "run_ids": [run_id], "current_run_id": run_id}
        run = {"schema_version": "1.0.0", "id": run_id, "investigation_id": inv_id, "state": "awaiting_input",
               "created_at": now, "started_at": None, "ended_at": None, "application_epoch": epoch,
               "worker_generation": None, "manifest": manifest, "assessment_id": None,
               "coverage": [], "coverage_plan": [], "failure": None}
        validate("Investigation", inv)
        validate_run(run)
        with self.tx() as db:
            db.execute("INSERT INTO investigations(id,payload,expires_at) VALUES(?,?,?)",
                       (inv_id, canonical(inv), after_days(1)))
            db.execute("INSERT INTO runs VALUES(?,?,?,?)", (run_id, inv_id, run["state"], canonical(run)))
            if request["preserve_evidence"]:
                db.execute("INSERT INTO preservation_policy VALUES(?,?)", (inv_id, after_days(settings["preserved_evidence_retention_days"])))
            db.execute("INSERT OR IGNORE INTO configurations VALUES(?,?)", (manifest["configuration_sha256"], canonical(manifest)))
        return inv

    def preservation_deadline(self, inv_id):
        with self.lock:
            row=self.db.execute("SELECT expires_at FROM preservation_policy WHERE investigation_id=?",(inv_id,)).fetchone()
        return row[0] if row else None

    def investigation(self, inv_id):
        validate("InvestigationId", inv_id)
        with self.lock:
            row = self.db.execute("SELECT * FROM investigations WHERE id=?", (inv_id,)).fetchone()
        require(row is not None and not row["hidden"] and row["expires_at"] > utc(), "NOT_FOUND")
        return json.loads(row["payload"])

    def reanalyze(self, inv_id, manifest, epoch):
        inv = self.investigation(inv_id)
        require(self.run(inv["current_run_id"])["state"] in TERMINAL, "STATE_CONFLICT")
        validate_manifest(manifest)
        now, run_id = utc(), identifier("run")
        run = {"schema_version": "1.0.0", "id": run_id, "investigation_id": inv_id, "state": "awaiting_input",
               "created_at": now, "started_at": None, "ended_at": None, "application_epoch": epoch,
               "worker_generation": None, "manifest": manifest, "assessment_id": None,
               "coverage": [], "coverage_plan": [], "failure": None}
        validate_run(run)
        inv["current_run_id"] = run_id
        inv["run_ids"].append(run_id)
        inv["status"] = "awaiting_input"
        validate("Investigation", inv)
        with self.tx() as db:
            db.execute("INSERT INTO runs VALUES(?,?,?,?)", (run_id, inv_id, "awaiting_input", canonical(run)))
            db.execute("UPDATE investigations SET payload=? WHERE id=?", (canonical(inv), inv_id))
        return inv

    def run(self, run_id):
        validate("RunId", run_id)
        with self.lock:
            row = self.db.execute("SELECT payload FROM runs WHERE id=?", (run_id,)).fetchone()
        require(row is not None, "NOT_FOUND")
        value = json.loads(row[0])
        self.investigation(value["investigation_id"])
        return value

    def update(self, run_id, event, **fields):
        with self.tx() as db:
            row = db.execute("SELECT payload FROM runs WHERE id=?", (run_id,)).fetchone()
            require(row is not None, "NOT_FOUND")
            value = json.loads(row[0])
            value["state"] = transition(value["state"], event, actor="application")
            require(not {"id", "investigation_id", "manifest", "application_epoch", "created_at", "state"} & fields.keys(), "STATE_AUTHORITY")
            value.update(fields)
            if value["state"] in TERMINAL:
                value["ended_at"] = utc()
            validate_run(value)
            db.execute("UPDATE runs SET state=?,payload=? WHERE id=?", (value["state"], canonical(value), run_id))
            inv = json.loads(db.execute("SELECT payload FROM investigations WHERE id=?", (value["investigation_id"],)).fetchone()[0])
            inv["status"] = value["state"]
            db.execute("UPDATE investigations SET payload=? WHERE id=?", (canonical(inv), inv["id"]))
        return value

    def put(self, object_id, chunks):
        validate("ObjectId", object_id)
        temporary = ".stage-" + secrets.token_hex(16)
        fd = os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600, dir_fd=self.dirfd)
        try:
            for block in chunks:
                view = memoryview(block)
                while view:
                    count = os.write(fd, view)
                    require(count > 0, "UPLOAD_QUOTA")
                    view = view[count:]
            os.fsync(fd)
            # link is exclusive: it never overwrites a finalized object.
            os.link(temporary, object_id, src_dir_fd=self.dirfd, dst_dir_fd=self.dirfd, follow_symlinks=False)
            os.fsync(self.dirfd)
        finally:
            os.close(fd)
            os.unlink(temporary, dir_fd=self.dirfd)

    def read_object(self, manifest):
        validate("ObjectManifest", manifest)
        fd = os.open(manifest["id"], os.O_RDONLY | os.O_NOFOLLOW, dir_fd=self.dirfd)
        try:
            info = os.fstat(fd)
            require(stat.S_ISREG(info.st_mode) and info.st_size == manifest["byte_length"], "OBJECT_LENGTH")
            chunks = []
            remaining = manifest["byte_length"]
            while remaining:
                block = os.read(fd, min(65536, remaining))
                require(bool(block), "OBJECT_LENGTH")
                chunks.append(block)
                remaining -= len(block)
            raw = b"".join(chunks)
            verify_object(manifest, raw)
            return raw
        finally:
            os.close(fd)

    def track_object(self, manifest):
        validate("ObjectManifest", manifest)
        run = self.run(manifest["run_id"])
        require(run["investigation_id"] == manifest["investigation_id"], "CROSS_SCOPE")
        self.read_object(manifest)
        with self.tx() as db:
            db.execute("INSERT INTO objects VALUES(?,?,?,?)", (manifest["id"], manifest["run_id"],
                       canonical(manifest), manifest["storage_state"]))

    def live_object(self, object_id):
        validate("ObjectId", object_id)
        with self.lock:
            row = self.db.execute("SELECT manifest FROM objects WHERE id=?", (object_id,)).fetchone()
            expiry = self.db.execute("SELECT expires_at FROM object_expiry WHERE id=?", (object_id,)).fetchone()
        require(row is not None, "EVIDENCE_MISSING")
        obj = json.loads(row[0])
        self.run(obj["run_id"])
        require(obj["storage_state"] == "available", "EVIDENCE_MISSING")
        require(expiry is None or expiry[0] > utc(), "RETENTION_EXPIRED")
        return obj

    def diagnostic(self, code):
        require(isinstance(code, str) and code.isupper() and len(code) <= 64, "INVALID_REQUEST")
        key = identifier("diagnostic")
        with self.tx() as db:
            db.execute("INSERT INTO diagnostics VALUES(?,?,?)", (key, code, utc()))
        return key

    def report(self, run_id):
        self.run(run_id)
        with self.lock:
            row = self.db.execute("SELECT payload FROM snapshots WHERE run_id=?", (run_id,)).fetchone()
        require(row is not None, "STATE_CONFLICT")
        report = json.loads(row[0])
        validate_report(report)
        return report

    def commit_report(self, run_id, report, *, hook=lambda phase: None):
        validate_report(report)
        require(report["run_id"] == run_id, "CROSS_SCOPE")
        self.run(run_id)
        with self.lock:
            existing = self.db.execute("SELECT payload FROM snapshots WHERE run_id=?", (run_id,)).fetchone()
        if existing:
            require(existing[0] == canonical(report), "IMMUTABLE_SNAPSHOT")
            return json.loads(existing[0])
        # Files must have been independently verified and durably finalized first.
        for obj in report["graph"]["objects"]:
            require(obj["storage_state"] == "available", "OBJECT_STATE")
            self.read_object(obj)
        hook("objects_finalized")
        with self.tx() as db:
            existing = db.execute("SELECT payload FROM snapshots WHERE run_id=?", (run_id,)).fetchone()
            if existing:
                require(existing[0] == canonical(report), "IMMUTABLE_SNAPSHOT")
                return json.loads(existing[0])
            run = json.loads(db.execute("SELECT payload FROM runs WHERE id=?", (run_id,)).fetchone()[0])
            require(report["manifest"] == run["manifest"]
                    and report["investigation_id"] == run["investigation_id"], "STATE_CONFLICT")
            target = report["run_state"]
            event = {"completed": "commit_completed", "partial": "commit_partial", "failed": "fatal",
                     "cancelled": "cancel_confirmed", "interrupted": "application_restart"}[target]
            require(transition(run["state"], event, actor="application") == target, "STATE_CONFLICT")
            inv_row = db.execute("SELECT * FROM investigations WHERE id=?", (run["investigation_id"],)).fetchone()
            require(not inv_row["hidden"] and inv_row["expires_at"] > utc(), "STATE_CONFLICT")
            inv = json.loads(inv_row["payload"])
            for obj in report["graph"]["objects"]:
                existing_obj = db.execute("SELECT manifest,state FROM objects WHERE id=?", (obj["id"],)).fetchone()
                if existing_obj:
                    prior = json.loads(existing_obj[0])
                    require(existing_obj[1] == "finalized_unreferenced"
                            and {k:v for k,v in prior.items() if k not in {"storage_state", "retention"}}
                            == {k:v for k,v in obj.items() if k not in {"storage_state", "retention"}}, "OBJECT_STATE")
                    db.execute("UPDATE objects SET manifest=?,state=? WHERE id=?", (canonical(obj), obj["storage_state"], obj["id"]))
                else:
                    db.execute("INSERT INTO objects VALUES(?,?,?,?)", (obj["id"], run_id, canonical(obj), obj["storage_state"]))
                if obj["retention"] in {"preserved_original", "preserved_derivative"}:
                    expires = self.preservation_deadline(inv["id"])
                    require(inv["preserve_evidence"] and expires is not None and expires > utc(), "STATE_CONFLICT")
                    db.execute("INSERT INTO object_expiry VALUES(?,?)", (obj["id"], expires))
            for node in report["graph"]["evidence"]:
                db.execute("INSERT INTO evidence VALUES(?,?,?,?)", (node["id"], run_id, node["object_id"], canonical(node)))
            for edge in report["graph"]["edges"]:
                db.execute("INSERT INTO edges VALUES(?,?,?,?)", (run_id, edge["parent_id"], edge["child_id"], canonical(edge)))
            for finding in report["findings"]:
                db.execute("INSERT INTO findings VALUES(?,?,?)", (finding["id"], run_id, canonical(finding)))
            for row in report["coverage"]:
                db.execute("INSERT INTO coverage VALUES(?,?,?,?)", (run_id, row["target_id"], row["analyzer"]["id"], canonical(row)))
                if row["diagnostic_id"] is not None:
                    db.execute("INSERT OR IGNORE INTO diagnostics VALUES(?,?,?)",(row["diagnostic_id"],"INSPECTION_FAILURE",utc()))
            db.execute("INSERT INTO snapshots VALUES(?,?,?,?)", (report["id"], run_id, report["snapshot_sha256"], canonical(report)))
            run.update(state=target, assessment_id=report["id"], ended_at=utc(), coverage=report["coverage"],
                       coverage_plan=report["coverage_plan"])
            validate_run(run)
            db.execute("UPDATE runs SET state=?,payload=? WHERE id=?", (target, canonical(run), run_id))
            inv["status"] = target
            db.execute("UPDATE investigations SET payload=? WHERE id=?", (canonical(inv), inv["id"]))
            hook("before_commit")
        hook("committed")
        return report

    def save(self, run_id):
        report, run = self.report(run_id), self.run(run_id)
        with self.tx() as db:
            row = db.execute("SELECT saved_at,expires_at FROM investigations WHERE id=?", (run["investigation_id"],)).fetchone()
            now, expires = row[0] or utc(), row[1] if row[0] else after_days(self.settings()["saved_report_retention_days"])
            db.execute("UPDATE investigations SET saved_at=?,expires_at=? WHERE id=?", (now, expires, run["investigation_id"]))
        return {"snapshot_id": report["id"], "saved_at": now, "expires_at": expires}

    def history(self, *, saved_only=False):
        with self.lock:
            rows = self.db.execute("SELECT payload FROM investigations WHERE hidden=0 AND expires_at>? "
                                   + ("AND saved_at IS NOT NULL " if saved_only else "") + "ORDER BY id DESC", (utc(),)).fetchall()
        return sorted([json.loads(r[0]) for r in rows], key=lambda x: (x["created_at"], x["id"]), reverse=True)

    def delete(self, inv_id):
        validate("InvestigationId", inv_id)
        with self.tx() as db:
            existing = db.execute("SELECT payload FROM deletion_tasks WHERE investigation_id=? ORDER BY rowid LIMIT 1", (inv_id,)).fetchone()
            if existing:
                task = json.loads(existing[0])
            else:
                require(db.execute("SELECT id FROM investigations WHERE id=?", (inv_id,)).fetchone() is not None, "NOT_FOUND")
                ids = [r[0] for r in db.execute("SELECT o.id FROM objects o JOIN runs r ON r.id=o.run_id WHERE r.investigation_id=? ORDER BY o.id", (inv_id,))]
                tasks = []
                for start in range(0, max(1, len(ids)), 256):
                    item = {"schema_version": "1.0.0", "id": identifier("deletion"), "investigation_id": inv_id,
                            "state": "pending", "object_ids": ids[start:start+256], "attempt": 0,
                            "requested_at": utc(), "diagnostic_id": None}
                    validate("DeletionTask", item)
                    db.execute("INSERT INTO deletion_tasks VALUES(?,?,?)", (item["id"], inv_id, canonical(item)))
                    tasks.append(item)
                task = tasks[0]
            db.execute("UPDATE investigations SET hidden=1 WHERE id=?", (inv_id,))
        return {"deletion_id": task["id"], "investigation_id": inv_id, "state": "pending_delete"}

    def cleanup_object(self, object_id, state="deleted"):
        validate("ObjectId", object_id)
        with self.tx() as db:
            row = db.execute("SELECT manifest FROM objects WHERE id=?", (object_id,)).fetchone()
            if row:
                obj = json.loads(row[0]); obj["storage_state"] = state
                db.execute("UPDATE objects SET state=?,manifest=? WHERE id=?", (state, canonical(obj), object_id))
        try:
            os.unlink(object_id, dir_fd=self.dirfd)
            os.fsync(self.dirfd)
        except FileNotFoundError:
            pass

    def reconcile(self, *, startup=True):
        counts = {"interrupted": 0, "orphaned": 0, "missing": 0, "corrupt": 0, "deleted": 0}
        with self.lock:
            rows = self.db.execute("SELECT id,payload FROM runs").fetchall()
        states = {row[0]: json.loads(row[1])["state"] for row in rows}
        for row in rows:
            run = json.loads(row[1])
            if startup and run["state"] not in TERMINAL and run["state"] != "awaiting_input":
                self.update(row[0], "application_restart")
                counts["interrupted"] += 1
        with self.lock:
            objects = {r[0]: json.loads(r[1]) for r in self.db.execute("SELECT id,manifest FROM objects")}
        for name in os.listdir(self.dirfd):
            if startup and (name.startswith(".stage-") or name not in objects):
                # Only direct regular files; no recursive traversal or followed links.
                os.unlink(name, dir_fd=self.dirfd)
                counts["orphaned"] += 1
        for key, obj in objects.items():
            if not startup and states[obj["run_id"]] not in TERMINAL:
                continue
            if obj["storage_state"] != "available":
                self.cleanup_object(key, state=obj["storage_state"] if obj["storage_state"] in {"expired", "missing", "corrupt", "deleted"} else "deleted")
                continue
            if obj["retention"] in {"temporary_input", "temporary_result"}:
                self.cleanup_object(key)
                continue
            try:
                self.read_object(obj)
            except FileNotFoundError:
                self.cleanup_object(key, "missing"); counts["missing"] += 1
            except (ContractError, OSError):
                self.cleanup_object(key, "corrupt"); counts["corrupt"] += 1
        with self.lock:
            expired = [r[0] for r in self.db.execute("SELECT id FROM investigations WHERE expires_at<=? AND hidden=0", (utc(),))]
        for key in expired:
            self.delete(key)
        with self.lock:
            expired_objects = [r[0] for r in self.db.execute("SELECT id FROM object_expiry WHERE expires_at<=?", (utc(),))]
        for key in expired_objects:
            self.cleanup_object(key, "expired")
        with self.lock:
            tasks = [json.loads(r[0]) for r in self.db.execute("SELECT payload FROM deletion_tasks")]
        for task in tasks:
            if task["state"] == "completed":
                continue
            task.update(state="running", attempt=task["attempt"] + 1)
            with self.tx() as db:
                db.execute("UPDATE deletion_tasks SET payload=? WHERE id=?", (canonical(task), task["id"]))
            try:
                for key in task["object_ids"]:
                    self.cleanup_object(key)
                with self.tx() as db:
                    for table in ("edges", "coverage", "findings", "evidence", "snapshots"):
                        db.execute("DELETE FROM " + table + " WHERE run_id IN (SELECT id FROM runs WHERE investigation_id=?)",
                                   (task["investigation_id"],))
                    task["state"] = "completed"
                    db.execute("UPDATE deletion_tasks SET payload=? WHERE id=?", (canonical(task), task["id"]))
                counts["deleted"] += 1
            except OSError:
                task["state"] = "retry"
                with self.tx() as db:
                    db.execute("UPDATE deletion_tasks SET payload=? WHERE id=?", (canonical(task), task["id"]))
        return counts
