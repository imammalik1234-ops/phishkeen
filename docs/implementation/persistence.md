# Batch 2 persistence implementation

`phishkeen_app.storage.Store` owns SQLite and an object directory in a private
Linux filesystem directory. Its lifetime exclusive flock prevents concurrent
application/backup ownership. Schema version 1.0.0 is created transactionally by
SQLite DDL; incompatible versions fail closed. All domain queries use parameters.

SQLite uses DELETE journals, synchronous=EXTRA, foreign_keys=ON, secure_delete=ON
and a five-second busy timeout. The serialized writer avoids the WAL/checkpoint
recovery surface for this single-user application. EXTRA adds directory syncing
when DELETE journals are removed. Database files are mode 0600; objects are mode
0600 in a private directory. These settings depend on the Linux filesystem and
storage device honoring fsync. A process SIGKILL test is not a power-loss test.

Objects use app UUID names, descriptor-relative O_NOFOLLOW access, exclusive
staging creation, file fsync, exclusive hard-link finalization and directory
fsync. Snapshot commit verifies finalized bytes, then inserts graph, findings,
coverage, immutable snapshot and terminal outcome in one SQLite transaction.
The transport can issue committed ACK only after that transaction returns.
An exact snapshot replay returns the original bytes even after temporary input
has been deleted. A changed replay is rejected.

Startup reconciliation interrupts unfinished runs, removes abandoned staging
and unreferenced files, and records missing/corrupt retained objects. Periodic
reconciliation preserves active finalizations. Live accessibility changes never
rewrite snapshot bytes. Deletion hides an investigation immediately and records
bounded tasks; multi-run investigations partition tasks at 256 objects. Tasks
are retryable after interruption. Originals remain temporary unless preservation
is explicitly requested with a separately configured duration. Unsaved work
expires after one day; saved reports default to 30 configurable days.

An explicitly selected preservation duration is frozen when the investigation is
created. Changing settings affects future investigations; it cannot break a run
already receiving or analyzing input, extend old originals indefinitely, or
rewrite a historical snapshot. Reanalysis can reuse a still-available preserved
original and creates a fresh run. An expired or missing original is rejected.
Startup adds the internal preservation-policy table idempotently and backfills
existing preserved objects with their earliest recorded expiration.

The current database format is 1.0.0. The normal `tools/phishkeen.py start`
command performs transactional schema initialization and the idempotent internal
upgrade; there is no separate destructive migration command. Unknown format
versions fail closed. Future format upgrades require a separately versioned
migration and rollback/recovery qualification before changing that version.

Offline backup requires stopped application ownership. It reconciles abandoned
work, uses SQLite's Backup API, verifies retained object bytes and the v1
BackupManifest, then encrypts the complete set with AES-256-GCM and a fresh salt
and nonce. Scrypt derives the encryption key from the supplied passphrase. The
destination directory must be private. Temporary source/result objects are
excluded. Publication is exclusive and fsynced; no automatic external backup
is enabled. The current bounded implementation caps an archive at 256 MiB and
the v1 manifest at 1024 retained objects.

Restore authenticates and checks hashes, schema version, SQLite integrity,
foreign keys, report snapshots and the exact retained-object catalog in a fresh
staging directory. Current installation deletion tombstones and expired records
are applied before publication. An explicit new-installation choice is required
when no current tombstones are available; a historical backup alone cannot know
what was deleted later. Restore never overwrites or activates an installation.
Session credentials are absent from the archive; new application startup must
create a fresh epoch and session authority.

`tests/application/` exercises actual SQLite/filesystem operations and separately
launched processes killed at objects-finalized, before-commit and after-commit
boundaries. It also exercises encryption authentication failures and deletion
tombstones during restore. Physical power loss, full-disk encryption and hostile
host-administrator access are not established by these tests.
