# Persistence, retention and recovery semantics

This is a contract specification with pure invariant tests, **not** a SQLite,
filesystem, backup, migration or deletion implementation. SQLite plus app-owned
objects remains the approved direction. DELETE/EXTRA versus DELETE/FULL/WAL
durability/storage qualification from the addendum is still provisional.

## Ownership and states

Only the application allocates paths, object IDs, persistence records and retention
policy. Worker candidate labels/handles cannot become filenames. Source bytes are
temporary by default. Worker scratch is private ephemeral storage, outside the
persistent object store, with fresh → in_use → discarded states. It never enters
backups or saved-report retention. Runtime-confirmed termination is required before
a subsequent generation; discarded is not evidence of secure erasure from swap.

Object states and transitions are normative in persistence.json/lifecycle.json:

| State | Meaning / next states |
|---|---|
| staging | incomplete unservable bytes; finalized_unreferenced or pending_delete |
| finalized_unreferenced | bytes/hash finalized, DB reference not committed; available or pending_delete |
| available | committed live reference; pending_delete, expired, missing or corrupt |
| expired | logically inaccessible by policy; pending_delete |
| pending_delete | durable task owns physical cleanup; deleted |
| deleted | terminal metadata/tombstone; no resurrection |
| missing/corrupt | inaccessible integrity fault; pending_delete, or available only after independent restoration verification |

Temporary input/result objects are removed after required snapshot commit and
cleanup. Before removing bytes, update live accessibility/retention records so
missing-by-policy is distinguishable from corruption. Explicit preservation must
be requested, not inherited from a worker. Settings preserved retention null means
**unset**, not “keep forever”: reject preservation with STATE_CONFLICT until the
analyst configures a policy. This leaves the human preservation-duration decision
open. Proposed saved-report default is 30 days, configurable 1–3650 days; preserved
evidence uses a separate explicitly selected duration. Automatic external backup
is false. Source excerpts in saved reports are themselves sensitive retained data.

An immutable snapshot's ObjectManifest.storage_state is the state at snapshot
creation. Live object accessibility can later change without rewriting historical
assessment bytes. The current object catalog, not that old snapshot field, decides
whether a download is possible. Byte identity/representation/scope cannot mutate;
a changed representation gets a new object record. Physical deduplication is an
internal optional implementation detail requiring live reference accounting.

## Object/SQLite commit protocol and crash reconciliation

1. Allocate generated staging identity; receive/hash bounded bytes.
2. Validate object content length/hash; flush/fsync and finalize on the same
   filesystem; fsync the containing directory where supported.
3. Commit domain references, snapshot and terminal outcome in one SQLite
   transaction. Only then make a committed worker ACK eligible.
4. Apply temporary retention cleanup through durable deletion tasks.

A crash between 2 and 3 leaves finalized_unreferenced bytes. Startup reconciliation
must compare actual DB references and active leases before treating them as
abandoned. An application-owned grace period may prevent deleting an active
finalization; it must not infer liveness from worker claims. No-reference objects
are quarantined/deleted via a task; referenced missing/corrupt objects are marked
as faults and never silently recreated. A crash after step 3 but before ACK
returns the original committed outcome on authorized replay. A worker exit or
fsync alone is not a successful DB transaction.

Deletion is interruption-recoverable: mark/hide the investigation, revoke leases,
record DeletionTask, account for other live references, unlink only app-selected
objects, and persist task completion. pending → running → completed, or running
→ retry → running, is idempotent. Repeating DELETE returns the same logical task
while pending; a completed deletion remains inaccessible. Recoverability here
does not promise analyst undo or an undisclosed extra retention period. Never
delete another investigation's shared object or let worker cleanup reach storage.
Run expiry/abandoned-object/task reconciliation at startup and periodically.

## Backup and restore

BackupManifest lists schema versions, database digest and every retained available
object's ID, representation, byte length and digest, plus the manifest digest.
No paths or secrets are stored in it. Temporary input/results and worker scratch
are excluded. Quiesce admissions/writes/deletion; finish or interrupt work; use a
consistent SQLite Backup API snapshot and copy exactly its referenced retained
objects. Validate the complete set before atomically publishing a backup.
Destination encryption/permissions are required and separately verified; setting
encrypted_destination=true in JSON is not proof of encryption.

Restore into fresh staging, verify manifest/database/object hashes and lengths,
then SQLite integrity, foreign keys, schema compatibility and DB-to-object
references. Apply current expiry/deletion policies so old backups do not silently
resurrect deleted data. Invalidate sessions, epochs and leases before serving.
Keep the previous installation until activation is validated. The pure
validate_backup_bytes function checks bytes/manifest relationships only; it
cannot prove SQLite integrity, encryption or restore readiness. Full restore,
physical crash durability and host full-disk-encryption coverage remain untested.
