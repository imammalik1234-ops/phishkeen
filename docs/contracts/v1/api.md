# API v1.0.0

`api-routes.json` is the exact route/schema/status catalog. Entity field names and
constraints are in `contracts.schema.json`; no handler is implemented here.
All endpoints require the local server-managed session. All mutations require
exact Origin and CSRF validation. Host/session protections from Day 1 remain
mandatory and unqualified in real browsers. No bearer credentials in URLs,
wildcard CORS, trusted client forwarding headers or mutating GETs are permitted.
Contract checker security booleans represent trusted middleware decisions; they
are not client-controlled request fields or an authentication implementation.

| Method and route | Request | Successful response / status | Semantic precondition |
|---|---|---|---|
| POST /api/v1/investigations | CreateRequest | InvestigationResponse / 201 | eml only; profile available; preservation policy explicit |
| PUT /api/v1/investigations/{id}/input | Raw bytes | RunResponse queued / 202 | matching awaiting/receiving run; complete admitted input; queue reservation |
| GET /api/v1/investigations/{id} | No body | InvestigationResponse / 200 | authorized resource, not deleted |
| GET /api/v1/runs/{id} | No body | RunResponse / 200 | authorized resource |
| POST /api/v1/runs/{id}/cancel | Empty object | RunResponse cancelling/cancelled / 202 | unfinished run; cancelled repeat is idempotent; completed/partial/failed/interrupted conflict |
| GET /api/v1/runs/{id}/report | No body | ReportResponse / 200 | application-committed snapshot; no speculative terminal report |
| GET /api/v1/runs/{id}/evidence/{evidence_id} | No body | EvidenceResponse / 200 | evidence belongs to run; metadata only, not arbitrary file serving |
| POST /api/v1/runs/{id}/save | SaveRequest | SaveResponse / 200 | snapshot exists; repeated save returns original receipt, does not silently extend expiry |
| POST /api/v1/investigations/{id}/reanalyze | ReanalyzeRequest | RunResponse queued / 202 | preserved input available and verified; no active run; new run ID and frozen manifest |
| GET /api/v1/history | PageQuery | HistoryResponse / 200 | saved-report investigations only |
| DELETE /api/v1/investigations/{id} | No body | DeleteResponse / 202 | revoke active leases and hide data; durable recoverable deletion task |
| GET /api/v1/capabilities | No body | CapabilitiesResponse / 200 | curated actual runtime manifest, not installed package inventory |
| GET /api/v1/settings | No body | SettingsResponse / 200 | local authorization |
| PATCH /api/v1/settings | SettingsPatch | SettingsResponse / 200 | expected_revision matches; at least one change; conflicting revision → STATE_CONFLICT |

Success envelopes have schema_version, data, diagnostic_id. All JSON fields are
strict, including nested entities. CreateRequest requires an explicit
preserve_evidence boolean and profile_id. Pasted-text input is reserved in the
domain model but rejected by the v1 create request until separately qualified.
There are no arbitrary filenames/paths in creation, input or evidence responses.
EvidenceResponse returns provenance metadata; deleted evidence bytes are never
reconstructed from a historical available flag.

History normalizes absent query values to limit=25 and cursor=null before
validation. Limit is 1–100; cursor is at most 512 base64url characters. Unknown
query keys fail. Ordering is descending (created_at, investigation ID), with a
stable last-key anchor. A cursor MUST authenticate schema version, last key and
filter/scope binding; malformed/forged/wrong-scope/expired cursors yield
INVALID_REQUEST, not an offset query or SQL fragment. Cursor signing and storage
pagination are not implemented. Do not silently truncate an entity's run_ids.

## Input admission contract (no implementation in Day 2)

PUT input uses application/octet-stream, identity Content-Encoding, one raw .eml,
and no multipart or compressed HTTP body. JSON validation is not the upload
boundary. The reference request checker validates only these transport metadata;
it never reads input bytes. Day 3 MUST count actual bytes while receiving,
regardless of declared Content-Length, before any email parser or worker dispatch.
Use the effective configured limit (candidate 25 MiB), one upload, bounded queue,
idle/absolute deadlines and staging quota from limits.json. Missing length is not
an exemption. Conflicting framing, incomplete/disconnected uploads, timeout,
quota exhaustion, disk-full or short writes must reject and clean staging.
Oversized/rejected input MUST cause zero parser invocations and zero dispatches.
Hash only the original admitted bytes; no text conversion before the digest.

Admission must reserve queue/staging capacity before body receipt. QUEUE_BUSY is
409 and retryable; a pending upload cannot grow an unbounded queue. A repeated PUT
after finalization is STATE_CONFLICT, not implicit replacement or reanalysis.
No retry creates duplicate runs or changes already completed bytes.

## Errors and representations

Error is a strict envelope: schema_version plus error.code, safe message,
retryable and diagnostic_id. `api-routes.json.error_status` binds every stable
code to HTTP status: 400 invalid requests/IDs/incomplete input, 401 unauthorized,
403 CSRF/forbidden, 404 unknown resource/missing evidence, 409 state/cancel/queue/
version/interruption conflicts, 410 expired retention or unavailable input,
413 actual-byte overflow, 415 unsupported input, 408 upload timeout, 507 quota,
503 unavailable worker and 500 internal error. Authorize before disclosing
whether a resource exists. The constructor emits a fixed safe message; never
copy exception strings, worker diagnostics, source content or stack traces into
public messages. Diagnostic IDs link to bounded sanitized internal logs only.

Missing and intentionally expired evidence differ: metadata may survive, but
unavailable bytes return EVIDENCE_MISSING (404) or RETENTION_EXPIRED (410) if the
requested operation requires bytes. Corruption must not be served. Raw source
download is not an implicitly authorized preview feature.

The canonical report API response is JSON ReportResponse. HumanReport describes
the same snapshot's eight-section human-readable document model; RenderedReport
describes a future text/plain or text/html materialization bound to its ID and
digest. A future renderer/export transport must verify these bindings and serve
inert, escaped content with restrictive headers. There is no new unversioned
download route or implemented HTML handler here; the v1 JSON endpoint is complete
and human rendering remains an integration task, not an invented report format.
