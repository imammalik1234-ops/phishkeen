# PhishKeen — Day 3 Input Foundation Report

Date: 30 November 2026, Asia/Singapore. Branch: `chore/rename-phishkeen`.

**Bounded admission/storage implemented; Day 3 as a whole is blocked on a missing
MIME descriptor contract.** No worker parser, MIME inventory or parser-result
adapter was invented. This follows the batch instruction to document a missing
contract and stop the affected implementation. Passing admission tests do not
establish a working email investigation workflow or production readiness.

## Review and preservation

Reviewed the actual Day 1 validation report, Day 2 report, contract README,
schema definitions, API/IPC, lifecycle, transformations, limits, persistence and
evidence specifications, ADR-004 contract-boundary clarification and existing
tests. The supplied complete project-context attachment provides the original
proposal, review feedback and validation/ADR context; these originals are not
independent repository files. The approved three-container topology, offline
static inspection and unresolved orchestration/registration boundary remain.

Initial Git state: modified `.gitignore`, `phishing_ui.py`; untracked
`DAY2_CONTRACTS_REPORT.md`, `docs/`, `phishkeen_contracts/`, `poc/`, `reports/`,
`scripts/`, `tests/`, `tools/`. All inherited changes were preserved.
`reports/day3-input-foundation/initial-state.json` records the branch, status and
SHA-256 of 120 pre-existing files before implementation. Comparison found zero
changed/missing files. The baseline excludes `.git`, research input data, model
binaries, credential/config/cache directories and secret-like file extensions;
it is not a claim of a byte audit of excluded files. No datasets, model artifacts,
old code, old tests, Day 1 files or Day 2 specifications were edited or loaded.

## Implemented scope

`phishkeen_input` is a small application-core library, separate from the research
prototype and Day 1 harness. It imports the unchanged Day 2 validators. It provides:

- Explicit validated immutable `InputLimits`, with no default policy values.
- A synchronous binary-stream receiver using bounded `read(size)` calls, counting
  actual bytes, stopping at the first observed excess byte without draining.
- Streaming SHA-256 over admitted original bytes, with no text conversion or
  whole-input hash buffer. Rejected input never yields an accepted reference.
- Temporary storage, pre-read capacity reservation, safe generated identities,
  app-owned original-byte manifests/evidence and bounded offset reads.
- Context-managed cleanup on success, admission failure, downstream exception,
  cancellation and interruption. A read reference becomes unusable after close.
- A separate repeatable verifier that records tests, basic source checks,
  preservation and test-directory cleanup without rewriting Day 1/2 evidence.

This is a bounded byte-admission foundation. It does not yet establish that the
bytes form an email. Arbitrary bounded binary input may reach the finalized local
byte-reference stage; semantic email acceptance requires the blocked parser.
Filename extensions and declared media types cannot establish that fact.

## Exact contracts used

All references below are to the unchanged bundle
`docs/contracts/v1/contracts.schema.json`, schema version **1.0.0**, Draft 2020-12,
`$id: urn:phishkeen:contracts:1.0.0`. API and worker protocol versions remain
**1.0.0**.

| Contract | Application in this batch |
|---|---|
| `#/$defs/InvestigationId`, `RunId`, `ObjectId`, `EvidenceId` | Trusted app-supplied scope is validated; object/evidence IDs are newly allocated by app code |
| `#/$defs/ObjectManifest` | Exact required fields, original length/SHA-256, `raw_eml`, null character length, `temporary_input`, `finalized_unreferenced` |
| `#/$defs/Evidence`, `Locator`, `Trust` | One original-byte root, no parents/analyzer, message locator, `application_verified_bytes` limited to byte identity |
| `#/$defs/EvidenceGraph` | Synthetic test validates the root/manifest scope and independently supplied actual bytes using the existing semantic validator |
| `api.md`, `api-routes.json` | Actual-byte pre-parser admission and existing public error categories; no HTTP implementation |
| `lifecycle.json`, `persistence.json`, associated prose | Incomplete bytes do not finalize; temporary finalized bytes are not DB-available; no queued/running/completed transition is asserted |
| `#/$defs/ResourceLimits`, `limits.json` | Raw-byte ceiling respected; provisional profile values are not copied as approved production defaults |

The existing public error categories used are `INVALID_REQUEST` (including empty
input), `UPLOAD_TOO_LARGE`, `UPLOAD_INCOMPLETE`, `UPLOAD_TIMEOUT`, `UPLOAD_QUOTA`,
`QUEUE_BUSY`, `INTERRUPTED`, `STATE_CONFLICT`, `INPUT_UNAVAILABLE` and
`UNSUPPORTED_INPUT`. Errors do not copy OS messages or email content. This is an
internal library; a future HTTP adapter must use the existing safe Error envelope
and authorization policy. Cancellation uses `INTERRUPTED` as a local rejection,
not a direct write to the authoritative run state.

## Contract gap — affected work stopped

`evidence-and-reports.md` requires `parsed_message` and `mime_part` objects to be
materialized serialized descriptors with their own hashes. However, none of the
72 `$defs` specifies the fields or encoding of those descriptor bytes. There is
no MimeInventory, MimePart or parsed-message descriptor payload definition.
`WorkerEvidence` describes the candidate, parent, handle, representation and
transformation; it does not define header/MIME inventory content.
`WorkerObservation` wraps evidence/finding/coverage, not a MIME inventory.
The Day 2 object fixtures contain synthetic placeholder bytes, not descriptor
examples from which a normative schema could be derived.

Consequently, a MIME result could pass the existing envelope/hash checks while
carrying arbitrary unspecified bytes. Choosing new header lists, MIME fields,
defect codes or truncation flags would silently create the missing convention.
The PK-JSON1 encoding defines canonical JSON bytes but does not define these
objects' fields or their semantics.

Required decisions before continuing affected work:

1. Approve explicit versioned parsed-message/MIME descriptor payload contracts,
   including ordered repeated headers, raw versus decoded values, declared
   content type/disposition/CTE/filename metadata, part relationships/root/path
   conventions, count/depth definitions, defects and truncation/completeness.
2. Specify how retained observations and partial inventories bind to the existing
   evidence/locator and coverage-plan model, including malformed/unsupported/
   limit outcomes. Retained descriptors must remain `analyzer_reported` after
   independent byte verification; no invented original offsets.
3. Define effective header/count/retained-byte/metadata/text budgets and how they
   are frozen/versioned in configuration. `ResourceLimits` has raw bytes, MIME
   parts/depth and derived bytes, but no dedicated header or retained-text limits.
   A configuration digest alone does not define the missing configuration fields.
4. Decide descriptor-schema versioning and its validation/admission rules without
   silently changing the selected Day 2 wire version or closed object fields.
   A separate explicitly selected descriptor version may be possible; it needs
   review rather than being chosen implicitly here.

The worker parser module, pre/in-parse MIME structural guards, inventory evidence
serialization, standalone parser-result adapter and complete raw-to-worker-input
handoff are **not implemented**. Existing Day 2 validators remain unchanged and
are not relabelled as a completed Day 3 parser gateway. Live dispatch remains
separately prohibited and blocked on trusted registration/orchestration.

## Limits and streaming behavior

Every `InputLimits` field is required; booleans, nonintegers, nulls, nonpositive
values and inconsistent combinations fail closed. This dataclass is a local
Python configuration API, not a replacement wire/profile schema.

| Explicit field | Behavior |
|---|---|
| `maximum_bytes` | Positive; at most the existing ObjectManifest ceiling of 104857600 bytes |
| `chunk_bytes` | Positive, at most 262144; each request is also capped at remaining budget plus one overflow-detection byte |
| `idle_ms` | Positive, at most duration; checked around reads and before/after fsync |
| `duration_ms` | Positive, at most 3600000; absolute elapsed limit is never extended by progress |
| `concurrent_objects` | Positive, at most 1024; counts receiving and retained admitted objects |
| `staging_bytes` | At least one maximum-sized input; at most integer-safe 2^53−1; worst-case reservation per object |

The numeric ceilings are defensive library bounds, not production-selected
operational values. Tests use 1024-byte input, 17-byte chunks, 1000/5000-ms
deadlines, four objects and 4096-byte staging; a generated-stream test uses 1 MiB
and 4-KiB chunks. All are explicitly supplied test values. No production profile,
global defaults or deployment configuration was introduced.

Reservation precedes the first read and remains until the reference closes.
Concurrency exhaustion gives QUEUE_BUSY; insufficient reserved byte capacity gives
UPLOAD_QUOTA. This deliberately conservative policy includes accepted inputs to
prevent accumulation by slow consumers. It is process-local and instance-local,
not a filesystem quota or a coordinated multi-process admission service. One
application-owned store and external disk/resource controls are required later.
Filesystem metadata/allocation overhead is not included in the logical byte quota.

An over-limit stream is read only through byte limit+1. The overflowing chunk is
neither written nor included in a published hash. No result, parser invocation or
dispatch occurs; no parser/dispatch hook exists in this library. Invalid read
types or overlong returns fail. Short nonempty chunks remain valid progress.
Disk-full, failed fsync and short writes reject instead of accepting partial bytes.

`expected_bytes` is optional transport metadata, used only as an additional
rejection check. It cannot bypass the actual-byte ceiling. A premature clean EOF
cannot be distinguished from successful completion without trusted framing/length
information. A future adapter must certify complete HTTP framing and map client
disconnect to an error; it must not present incomplete unknown-length bodies as
successful EOF. Read errors/EOF exceptions reject; TimeoutError rejects as timeout.

**Synchronous deadline limitation:** checks before and after reads reject late
returns, but cannot interrupt a permanently blocked `stream.read`, disk write or
fsync. Cancellation is cooperative at those checkpoints. An asynchronous/cancellable
transport with absolute I/O deadlines is still required; no hard upload-duration
or cancellation-latency guarantee is claimed. No such production transport was
authorized in this batch.

## Storage, evidence ownership and cleanup

The caller supplies a trusted absolute temporary parent outside the repository.
Tests explicitly use Linux `/tmp`. Relative/traversing paths, repository paths
and parents enclosing the repository are rejected. Directory components are
opened relative to pinned descriptors with O_DIRECTORY/O_NOFOLLOW/O_CLOEXEC;
symlink ancestors are rejected. The final parent must be app-owned private storage
or an appropriately owned sticky temporary directory.

A fresh random private directory is created with 0700 permissions. Each leaf is
generated independently, created using O_CREAT/O_EXCL/O_NOFOLLOW/O_CLOEXEC and
0600 permissions, verified as app-owned regular storage, and unlinked immediately.
The app retains only the descriptor. This prevents named partials being mistaken
for finalized inputs and removes a byte-bearing pathname before receipt begins.
The implementation uses descriptor-relative operations documented in the
[Python OS reference](https://docs.python.org/3.14/library/os.html#files-and-directories).
Permissions are checked rather than silently accepting weaker filesystem behavior.

No filename, client hash, content type, storage path, evidence/object ID or worker
authority parameter is accepted by the receiver. Submitted header/filename claims
remain uninterpreted raw bytes. There is no retained display-filename field in
the selected input contracts; none was added. Investigation/run IDs are supplied
only by trusted application code, not extracted from the byte stream.

After complete EOF, length checks, cancellation/deadline checks and file fsync,
the app creates exact schema-valid original-byte manifest/evidence records.
`finalized_unreferenced` means locally finalized temporary bytes, with no DB
reference/publication, queue reservation or persisted run transition.
The generated root has a message locator and no invented byte offsets or analyzer.
Hashes establish identity of the original bytes, not sender authenticity,
semantic correctness, a safe email or an assessment. Returned metadata is copied
so callers cannot mutate the store's authoritative copy through a returned dict.

`AdmittedInput.read_at` permits only bounded, nonnegative offset reads through an
app-owned reference; it exposes no path/fileno API. It is for controlled local
tests or a future app spooler, not a serialized worker capability or a permission
to pass descriptors/mounts to a worker. Python private attributes are not a
security boundary against malicious same-process code. The worker receives no
application storage in this batch.

Exiting `receive(...)` closes the descriptor and releases capacity, including when
the controlled consumer raises a simulated parser exception or interruption.
No success context persists an input beyond its explicit lifetime. Closing the
store removes only its exact empty generated directory; no recursive deletion is
used. Active stores cannot close while inputs remain. References become unusable
after cleanup, although returned metadata can remain historical metadata.

An initial unlink failure retries exact-leaf cleanup and rejects. Persistent
filesystem cleanup failure propagates; nonempty-root removal fails visibly.
The injected-failure test clears its own exact synthetic file after proving that
failure is visible. No library promises cleanup when the OS refuses operations.
Abrupt process death normally closes unlinked descriptors; a crash between leaf
creation and unlink can leave a named empty file, and empty private directories
can remain. Startup reconciliation is not implemented. Same-user/root process
access, swap, disk remanence and encryption are outside these permissions.

This ephemeral descriptor store deliberately cannot supply durable named objects,
DB commit, backup, preservation or crash resumption. Integration must retain
required bytes until the mandated snapshot/object transaction commits, then apply
the Day 2 deletion lifecycle. Local fsync is not a DB commit or committed worker
acknowledgement. No ACK or authoritative run completion is emitted here.

## Parser choice and resource limitations

For the blocked parser work, the proposed candidate is Python's maintained stdlib
`email.parser.BytesFeedParser` with explicit `email.policy.default`, avoiding a
new dependency. No parser implementation or qualification is claimed. Python
documents that incremental feeding returns a message object tree on close and
records some parse defects; incremental input alone does not establish bounded
tree memory or CPU. See the
[official parser documentation](https://docs.python.org/3.14/library/email.parser.html).

A future implementation must enforce structural/header/line/retained-data budgets
before or during allocation, not parse an unrestricted tree then count parts.
An original-byte cap alone still permits high part counts, deep nesting, long
headers and expensive interpretation. Decoder-specific defects may appear only
when decoding is requested; absence of a parse defect must not establish valid
transfer encoding. Declared types, dispositions and filenames are claims.
No decoded bodies or attachments are retained here.

Original admission uses O(chunk_bytes) working buffers and O(input bytes) hashing/
writing; the test producer generates a 1-MiB input without a whole-input buffer.
Library checks do not supply process containment. Day 1 CPU/memory/PID/no-IP
runtime controls and a separately enforced wall-clock termination mechanism are
still necessary for a future parser; Day 1's unavailable disk-I/O throttling and
unapproved lifecycle/key provider remain limitations.

## Verification

Command, from PowerShell:

```powershell
wsl.exe -d Ubuntu -- python3 -B /mnt/c/Users/imamm/Documents/GitHub/PhishKeen/tools/check_input_foundation.py
```

The runner uses the existing WSL Python environment, `-B`, repo PYTHONPATH and
PYTHONDONTWRITEBYTECODE=1. It runs separate unittest discovery for the new tests,
unchanged Day 2 contracts and original baseline. The nested test directories are
not packages, matching existing discovery conventions; all three invocations are
required. Exact commands, outputs, durations, source hashes and preservation are
recorded in `reports/day3-input-foundation/checks-*.json`.

| Suite/check | Result |
|---|---|
| Day 3 admission/storage | 44 tests, zero failures/errors, zero skips |
| Day 2 contracts | 70 tests, zero failures/errors, zero skips |
| Original repository baseline | 12 tests, zero failures/errors, zero skips |
| New source AST/compile and whitespace/tab/120-column checks | Final check passes; initial run caught six long lines, corrected in new files only |
| Pre-existing source/spec/report preservation | 120 compared, zero changed/missing |
| Generated temporary directories remaining after tests | Zero new directories |

Final evidence: `reports/day3-input-foundation/checks-1795992189686461932.json`.
Execution used WSL Python 3.14.4 and the existing jsonschema 4.19.2 installation.
`git diff --check` also passed; it covers tracked changes, while the new-file
whitespace/source checks above cover the added Python files.

Security cases cover actual byte limits, exact-boundary probe/overflow, short
chunks, generated large stream, exact original hash including binary bytes,
truncation, fake lengths, invalid stream returns, read errors, timeout/absolute
trickle checks, cancellation, disk-full, short writes, fsync/unlink failure,
exclusive collision/symlink handling, traversal, permissions, quotas, concurrent
object creation, identity ownership and cleanup/revocation. Simulated consumer
failure exercises cleanup; it is not a real parser test.

The unchanged Day 2 suite continues to test versions, strict fields, unknown IDs,
invalid refs/hashes/objects, oversized results, partial/unsupported/limited
coverage, trust and acknowledgements. These remain synthetic contract-model
tests, not evidence that a new parser emits or admits valid results.

**Blocked and not run:** basic/multipart/nested MIME inventory, repeated/missing
headers, malformed boundary/CTE, attachment metadata, deep/excessive MIME, retained
header/text limits, unsupported MIME, actual parser exceptions/timeouts and
parser-output-to-evidence validation. No skipped test placeholders disguise these
missing cases. Their implementation depends on the descriptor contract above.

Ruff, Black and Bandit were not installed in the existing environment and were
not installed for this task. The recorded syntax/basic-format checks and targeted
security unit tests are not substitutes for those analyzers or a security audit.
No Docker/runtime tests, dependencies, containers, network changes or services
were started. The module fails closed on native Windows; only Linux filesystem
semantics under WSL were exercised. Docker Desktop and native Linux are not
newly qualified by these tests.

## Exact new files and unresolved work

New files only; no pre-existing file was modified:

- `phishkeen_input/__init__.py`
- `phishkeen_input/limits.py`
- `phishkeen_input/storage.py`
- `phishkeen_input/admission.py`
- `tests/input_foundation/test_admission.py`
- `tools/check_input_foundation.py`
- `reports/day3-input-foundation/initial-state.json`
- `reports/day3-input-foundation/checks-1795992041604712483.json`
- `reports/day3-input-foundation/checks-1795992189686461932.json`
- `DAY3_INPUT_FOUNDATION_REPORT.md`

The first verifier record preserves the six formatting failures; its tests all
passed. The final record identifies the clean run and final source hashes.

Next required human decision: approve the missing descriptor/configuration
contracts and their version selection. Then implement and test the independently
bounded worker-side parser and exact result adapter against those contracts.
Operational byte/deadline/quota values still require production policy approval.
Production HTTP completion/deadline enforcement, queue/run integration, startup
reconciliation and durable persistence remain later integration work. Trusted
worker lifecycle/provisioning remains a separate architecture gate.

No production HTTP handlers, worker dispatch/registration/authentication,
controller, Docker API access, topology/configuration changes, database, UI,
retention engine, attachment extraction, network enrichment, ML inference, risk
engine or Day 4 work was added. No commit or push was performed. Day 1 and Day 2
files and all inherited uncommitted work were preserved.
