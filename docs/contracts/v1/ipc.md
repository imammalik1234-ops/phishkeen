# Worker protocol 1.0.0 and output admission

Transport is the application-owned worker Unix socket, separate from the ingress
HTTP socket. Day 1 proved the restricted read-only client mount on the tested
WSL rootless engine; it did not qualify this larger protocol. The worker never
gets application storage, networking, Docker access or path-based object APIs.

## Registration and authentication boundary

Trusted application/deployment code MUST provide Registration containing the
current application_epoch, expected worker_generation, independently established
image digest, key_id and fresh ≥32-byte random generation key. Key delivery and
runtime identity attestation MUST occur outside analyzer control, without logs,
command-line secrets or descriptor inheritance into analyzer children. The
controller/launcher mechanism is **unapproved and not implemented**. There is no
self-registration endpoint or fallback key. Live dispatch fails closed until
an approved provider exists. UUIDs and SO_PEERCRED alone cannot attest an image
or fresh container. A worker's claimed image digest cannot replace trusted
runtime registration. Fixture key bytes and all-zero image digest are synthetic.

Per-generation HMAC-SHA-256 authenticates message integrity and possession of the
registered key; it does not establish that observations are true or the process
is uncompromised. No pickle, eval, executable serialization or arbitrary command
messages exist. Each direction has a strictly increasing sequence starting at 1
for the generation, continuing across handshake/job assignment. It does not
reset at job assignment. Only one run lease is assigned per generation.

Handshake: application sends signed challenge with fresh nonce and supported
versions; worker hello echoes nonce, selects exact supported 1.0.0, and claims the
registered image digest; application verifies and sends register; worker ready
identifies the effective profile and canonical manifest digest. Unsupported
versions fail with VERSION_INCOMPATIBLE; no downgrade or major-only match. The
reference Admission model verifies worker hello/ready against trusted registration;
the actual channel/key provider and application send loop are not implemented.

Every envelope has schema_version, protocol_version, type, message_id,
application_epoch, worker_generation, sequence, investigation_id, run_id,
lease_id, payload, auth_tag. The three job identifiers are explicitly null only
for challenge/hello/register/ready. All later messages must exactly match the
assigned lease tuple. Application restart rotates epoch and revokes all old
leases. Generation keys are scoped to one lifetime and never reused.

auth_tag = lowercase hex HMAC(key, `PK-CONTROL1\0` + PK-JSON1(envelope without
auth_tag)). Both sender and receiver enforce schema/size/version/direction and
identity constraints; an authenticated worker still cannot send app-only commands.

## Message catalog and ordering

| Type | Sender | Payload definition / meaning |
|---|---|---|
| challenge | application | nonce, supported_versions |
| hello | worker | nonce, selected_version, image_digest |
| register | application | key_id, expected image_digest; no secret in payload |
| ready | worker | profile_id, manifest_sha256 |
| job_assign | application | input_handle, input_stream_id, input_sha256, input_bytes, lease_expires_at, frozen manifest |
| input_chunk_ack | worker | input stream_id, contiguous offset, byte_length; transport receipt only |
| input_received | worker | input handle/stream, actual byte_length and sha256 claim matching application manifest |
| heartbeat | worker | elapsed_ms; no lease extension |
| progress | worker | phase, completed_targets; bounded against application plan |
| object_offer | worker | scoped candidate_id, byte_length, sha256, representation; no destination |
| object_grant | application | candidate_id, opaque handle and fresh stream_id |
| object_begin/object_end | worker | exactly that granted handle and stream_id |
| observation | worker | one of WorkerEvidence, WorkerFinding, WorkerCoverage |
| cancel | application | analyst_request/deadline/shutdown reason |
| terminal | worker | finished/cancelled/failed plus exact admitted evidence/finding/coverage/object counts |
| ack_received | application | message_id, sequence; framed/authenticated transport receipt |
| ack_accepted | application | message_id, sequence; schema and semantic admission complete |
| ack_committed | application | terminal message_id, original snapshot_id and snapshot_sha256 |
| shutdown | application | committed/cancelled/failed; only after required persistence |
| shutdown_ack | worker | matching reason; normal exit is authorized only after committed ACK |

After assignment, application streams original bytes on input_stream_id. The
worker acknowledges contiguous input chunks and confirms exact length/hash before
any inspection observation is admitted. These receipts are worker claims about
transport; application independently established original-byte integrity before
assignment. The reference input phase tests only acknowledgements, not a real
upload or worker input spooler. Input binary reader/writer integration is Day 3+
work, and no MIME parser is implemented.

WorkerEvidence names a scoped candidate, one parent candidate, granted handle,
representation and allowed transformation/version/analyzer/locator. It cannot
choose an evidence ID or trust category. Worker locators refer to opaque
representation_handle, never application object_id; admission resolves it to the
known parent. Initial parent candidate `input` is application-owned. V1 worker
transformations are unary; the domain graph can represent additional relationships
only if each edge satisfies the catalog. Findings reference admitted candidate
evidence, known rule/analyzer/ruleset versions, concern, explanation and limitations.
Coverage can name only an application-planned target/analyzer pair.

## Framing and bounded streams

Every frame starts with a 4-byte unsigned network-order payload length. Payload
begins with a one-byte kind. Kind 0 is UTF-8 JSON (≤65536 JSON bytes, plus kind).
Kind 1 is 16 raw UUID bytes of stream_id, uint64 big-endian offset, 1–262144 data
bytes, and a 32-byte HMAC. Binary payload maximum is **262201 bytes** including kind;
total frame is at most 262205 bytes including length. Unknown kind/zero/truncated/
oversized length is rejected before allocation or body read. UUID bytes must
identify the app-granted stream for this live lease. Offset must equal bytes
already received; extra, overlapping, reordered and cross-stream data fail.

Binary MAC = HMAC(key, `PK-BIN1\0` + PK-JSON1(current epoch/generation/investigation/
run/lease object) + stream UUID bytes + uint64 offset + data). The control context
keys are exactly those returned by `Admission.binary_context`. Application input
and worker output use distinct app-generated stream IDs; the app admission side
accepts only its output grants. Binary frames do not invent separate control
sequence numbers; their stream/offset identity is the credit and replay key.
Control message IDs cannot be reused at a new sequence. The 4096-message lifetime
cap bounds the generation's control replay-ID ledger.

limits.json records validation targets: depth 16; control collections 256;
strings 8192 characters (individual fields usually tighter); output 100 MiB;
256 objects; 8 unacknowledged frames and 1 MiB unacknowledged bytes; heartbeat
every 5s/expiry 15s; absolute frame and blocked-write deadlines 10s; lease 120s;
terminal replay grace 15s. Effective profile limits can be tighter. Counts include
all offered output, not only interesting attachments. The 100-MiB ceiling includes
reserved object bytes, accepted control bytes, and binary framing/MAC overhead;
control/heartbeat metadata is not free unlimited output. Byte reservation precedes
buffer allocation. A stream cannot exceed its declared size; actual bytes are
hashed at completion before any evidence reference is admitted. Chunks count
toward the same unacknowledged window. Credits are released only when the trusted
transport has actually written accepted ACKs, not merely constructed a reply.

The finite Admission model holds bounded synthetic byte buffers to test these
invariants, then discards them; it is not the future filesystem receiver. Its
control receipt is schema/HMAC/sequence checked before returning accepted; it
does not itself transmit received/accepted ACK frames. Socket readers/writers must
use absolute deadlines, not a per-byte timeout that a trickle can reset, and
must independently enforce heartbeats while idle. Disconnect revokes unfinished
leases and discards streams; no unqualified binary-stream resumption. A retry
requires fresh run/generation handling, never an old worker resurrecting state.

Day 1 used 4-KiB frames and 0.75s deadlines. The 64-KiB/256-KiB v1 limits are
**provisional production-validation targets**, not claims of measured throughput
or adopted production resource suitability. Any wire-limit revision must be
explicitly versioned/negotiated; effective operational limits are frozen in the run.

## Admission, cancellation, commit and replay

Before accepted: enforce bounded parse, exact schema/version, HMAC, epoch,
generation, lease scope/deadlines, direction/phase, sequence/window; known analyzers
and rules; allowed provenance transitions and parent locators; verified object
length/digest; object/count/output budgets; planned coverage and terminal counts.
Unknown fields are never an extension channel for commands, Docker settings,
paths, trust, final assessments or authoritative lifecycle states. The app assigns
IDs, paths, retention, domain evidence, assessment and persistent state.

A valid-looking false finding cannot generally be detected from structure. The
reference model retains it as analyzer_reported, interpretation_verified=false.
Explicit trust/authority instructions or unknown rules are rejected. Schema and
byte checks prove structure and identity, not correct parsing or malicious intent.

Finished terminal requires all offered streams closed/verified, exact counters,
and every planned coverage result. Unsupported/encrypted/failed/limited inspection
remains explicit rather than silently absent. Application determines completed
versus partial; worker terminal has no assessment or lifecycle-state field.
Terminal counters count worker-admitted derived evidence/objects/findings/coverage,
excluding the application's pre-existing `input` root and input object. Output
budget exhaustion can force application-owned partial/interrupted finalization
without accepting another worker message just to report the exceeded limit.
Cancellation discards unverified buffers, blocks new observations, preserves
already admitted claims, and permits only cancelled/failed terminal messages.
Cancellation during finalization invalidates the pending success if it wins
before the application commit transaction.

Only application persistence may call record_durable_commit. That reference
callback records a supplied outcome; **it does not prove or perform durability**.
The runtime must finalize required objects and commit SQLite first. Normal worker
shutdown requires ack_committed; ack_received or ack_accepted never suffices.
Forced cancellation/crash is recorded as forced/interrupted, not successful exit.

An exact authenticated terminal replay returns the stored accepted outcome before
commit or the original committed snapshot ID/digest during the 15s grace. It
does not add another snapshot or consume new object credit. Altered terminal
content or message identity fails. A committed replay may return the original
outcome after lease expiry within this narrow grace; new work is still forbidden.
Old epochs/generations always fail. After app restart, authenticated local API
lookup retrieves historical outcome; an old worker cannot reauthorize itself.
