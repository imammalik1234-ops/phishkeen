# Application and worker integration

The local implementation has component, container, native Windows Chrome and
fault/recovery evidence. The [implementation report](../../BATCH2_IMPLEMENTATION_REPORT.md)
records historical Batch 2 evidence. The [Batch 3 report](../../BATCH3_IMPLEMENTATION_REPORT.md)
and [static-analysis specification](static-analysis.md) describe the current
engine profile and image-specific qualification. Component tests alone do
not establish container isolation, browser qualification or release readiness.

The FastAPI factory is `phishkeen_app.application.create_app`. HTTP handlers,
browser guards, upload/orchestration services, reports, storage and escaped views
are separate modules. The worker service implements the existing v1 JSON/binary
protocol over AF_UNIX. A separate host controller selects fixed Docker settings;
it does not accept images, commands, environments, mounts or arbitrary arguments
from its client. Containers receive no Docker API endpoint.

The local browser endpoint is HTTP at exactly `127.0.0.1:18766`, with ingress
publication restricted to host loopback by deployment tooling. This profile uses
HttpOnly, host-only, SameSite=Strict cookies without Secure because it serves
HTTP. It deliberately does not use the __Host- cookie prefix, which requires
Secure. Host, Origin, Fetch Metadata, CSRF tokens and a short-lived one-time
pairing code protect browser access; there is no CORS allowance. The threat
model trusts the local host account and loopback routing. HTTP does not defend
against privileged local interception. Non-loopback/remote deployment would need
a separately reviewed HTTPS, authentication and cookie configuration.

Sessions and CSRF authority are process-local and expire after eight hours or
one hour idle. Restart invalidates them, all bootstrap nonces and any issued code,
and rotates the application epoch. Startup does not pre-issue a code.
Pairing requires a pre-session browser nonce and token, the code,
same Origin and local Host. Codes expire ten minutes after issuance, are one-time and
are never returned through HTTP or logs. Get a code only through the explicitly
invoked local operator command. Browser views escape email observations and
load only local assets under a restrictive CSP; email HTML is never activated.

Pairing pages reuse the browser's current, server-issued bootstrap nonce while
it remains valid. Opening or reloading another tab does not replace that nonce
or invalidate the first form. Reuse never extends its original five-minute
deadline. Unknown, expired, consumed and pre-restart nonces remain invalid, and
the form token must still match the supplied cookie. Pairing error IDs now resolve
to durable `PAIR_FORM_*` or `PAIR_GUARD_*` diagnostic categories without storing
request values; repeated denials share a category record for at most one minute
to bound unauthenticated writes. Categories distinguish expired, consumed, absent
and mismatched codes, bootstrap/token failures, throttling and session capacity.
Browser messages explain recovery. An already connected browser opening `/pair`
returns to its dashboard. Earlier generic categories cannot reconstruct the
precise cause of historical requests.

The operator CLI asks the live authority over `/state/pairing.sock`, an app-UID
Unix socket with mode 0600 inside the existing mode-0700 state directory. Ingress
and workers cannot access that volume; there is no HTTP code-issuance endpoint.
The server checks peer UID, exact operation/version, frame sizes, deadlines and
bounded concurrency. Only `code` and credential-free `status` operations exist.
The host CLI invokes a finite app-UID helper through its existing Docker access;
containers still receive no Docker API. It verifies image/process continuity,
response shape, authority epoch and remaining lifetime before printing a code.

Explicit retrieval issues a code if none is active, it expired, it was consumed,
or less than two minutes remain. Otherwise it reuses the current code without
extending expiry. Issuance does not reset attempt throttling or revoke authenticated
sessions. Failed authority requests never fall back to a file. No new pairing
credential is persisted; startup removes the obsolete `pairing.code` snapshot.

Uploads require Content-Length, application/octet-stream and identity encoding.
The ingress rejects chunked transfer and ambiguous framing. The application
counts actual bytes independently, feeds the existing InputStore through a
bounded two-chunk queue, detects EOF/disconnect/timeout/cancellation and finalizes
source bytes before queued state. The current profile is 4 MiB, 128 MIME parts,
depth 12, 512 KiB retained derived bytes and a 15-second analysis/transfer budget.
Concurrency is one active worker and one queued/admitting run, with one upload.
Reports link known static rules to materialized scoped evidence and individual
inspection coverage. They never assign a numeric risk or establish email safety.
The current `static-threat-v1` profile replaces `static-mime-v1` for new runs.
Old snapshots retain their original manifests, assessments and bytes; reanalysis
creates a new run under the current profile rather than rewriting history.

The v1 contract permits null job identifiers only for challenge, hello, register
and ready. Accordingly the handshake is challenge → hello → register → ready →
job_assign; register/job_assign are the transmitted handshake acceptance points.
No invalid unscoped ACK envelope is invented. Subsequent control frames use
received and accepted ACKs. Binary ACK binding uses the active object's
object_begin message_id and the chunk's byte offset as sequence; streams are
serialized, so the identity is unambiguous. Accepted credit is released only
after the acceptance frame has been written. Committed ACK is sent only after
object fsync and SQLite snapshot commit. Exact terminal replay returns the
original committed snapshot rather than committing another report.

Controller protocol v1 is separate from worker IPC. It uses a fresh per-connection
nonce, installation identity, HMAC-authenticated fixed-shape requests/responses,
exact Linux peer UID, bounded frames and I/O deadlines. Operations are create,
stop and status. Worker keys are generated per generation and delivered over
private controller IPC and container stdin, never Docker arguments/environment
or logs. Parser children inherit no provisioning channel or worker socket.
Image identity and effective worker settings are inspected before provisioning.
The controller is part of the trusted computing base; compromise grants control
over its rootless Docker daemon and host-account assets. Rootless Docker does not
remove host/kernel/supply-chain risks. The watchdog enforces finite lifetimes;
restart reconciles only this installation's explicitly labelled worker containers.

Component tests exercise the actual Unix socket framing, authenticated complete
worker/parser/object/SQLite workflow and application HTTP/browser guards. Docker
runtime qualification, integrated ingress workflow and automated browser tests
are recorded separately under `reports/batch2/` and `reports/batch3/`.
Batch 2 manual pairing acceptance is complete. Batch 3 manual acceptance and the
remaining [release gates](release-qualification.md) are tracked separately.
