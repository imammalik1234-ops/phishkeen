# Evidence, trust, assessment and reports

The schema bundle is the field authority. Every entity includes schema_version;
ID, investigation/run references and representations must agree across the graph.
The semantic validators enforce facts that JSON Schema cannot express, including
graph acyclicity, parent-edge agreement, scope and digest relationships.

| Entity | Required information |
|---|---|
| Investigation | stable ID, input kind, created_at, explicit preservation choice, status, current/associated run IDs |
| Run | stable ID/scope, lifecycle, created/started/ended timestamps, epoch/generation, frozen manifest, assessment reference, coverage plan/results/failure |
| Evidence | stable ID/scope, kind/representation, object_id, SHA-256, trust, parent_ids, locator, analyzer, limitations |
| EvidenceEdge | parent/child IDs, transformation name/version/analyzer/source locator/limitations, child representation digest |
| ObjectManifest | app ID/scope, byte length, SHA-256, representation, optional character length, retention and storage state |
| Finding | app ID/scope, rule/analyzer/ruleset versions, category/trust/concern, statement, evidence references, explanation, limitations |
| Coverage | planned target, analyzer/version, outcome/reason, limits/diagnostic, source application or analyzer_reported |
| ReportSnapshot | immutable ID/scope/time, terminal state, manifest, graph, findings, coverage/plan, qualitative assessment, explicit sections, safety notice, digest |

## Provenance and locators

There is one application-verified raw_eml root per run. All evidence in v1 refers
to a materialized byte representation with its own ObjectManifest and digest.
Parsed-message/MIME-part representations are serialized descriptors, not a claim
that their digest equals any original byte slice. Decoded/transformed text/images/
QR/URL/domain representations use their actual materialized bytes. Historical
metadata survives deletion of bytes; an unavailable original does not erase its
recorded hash or magically become downloadable.

The closed transformation catalog includes parse_message, select_mime_part,
decode_transfer, decode_charset, extract_url, identify_image, decode_qr and
normalize_domain, all version 1.0.0. Exact allowed parent/child pairs are in
transformations.json. The synthetic graph includes raw → parsed → MIME → decoded
bytes → text → URL → domain, and decoded bytes → raster → QR → URL. It performs
none of those real analyses. Each edge names its source locator, analyzer/version,
child digest and limitations. Unknown/self/cyclic/cross-investigation/cross-run
relationships, duplicate IDs, nonexistent objects, incompatible representations,
and inconsistent digests are rejected.

Locator variants are message (known parent, no finer reliable location), header
(name and occurrence), mime_part (child-index path), original_bytes (original
object ID and half-open byte range), derived_text (materialized object ID,
decoder version and code-point range), embedded_object (parent representation,
relationship/member index). When raw offsets are unreliable, use message/header/
part relationship instead. Do not fabricate original offsets from parser output.
Range bounds must fit the named parent representation. A worker uses the parallel
WorkerLocator with an app-issued handle, resolved by the app before domain storage.

## Trust and limits of validation

| Trust | Meaning and authority |
|---|---|
| application_verified_bytes | app independently verified original bytes/length/digest; not sender authenticity or security interpretation |
| analyzer_reported | parser/analyzer observation admitted structurally; semantic correctness not independently established |
| derived_inference | application-labelled inference based on referenced evidence, not proof of compromise |
| analyst_confirmed | explicit locally authorized context supplied by the analyst, not a worker-selected label |

The raw root is the verified-byte fact; worker-derived representations retain
analyzer trust even after the application hashes their bytes. The contract rejects
upgrading extraction semantics to application_verified_bytes on derived nodes.
An application may add separate verified-byte facts in a future explicit model;
it cannot silently repurpose the semantic node's trust. Imported Authentication-
Results remains a claim. No QR payload decoded does not mean no QR exists.
No inspection result establishes clicks, compromise, authorization or intent
without additional evidence. Hashes identify bytes, not authenticity, benignness,
legal chain of custody or correctness of the transformation.

`validate_graph` without actual_objects checks internal consistency only. Supplying
actual bytes additionally verifies all currently available manifests. The worker
gateway independently verifies streamed bytes before object admission. Neither
operation proves the analyzer told the truth. Known-rule false statements may be
preserved as unverified; unknown references/authority instructions are rejected.

## Assessment and immutable reporting

Assessment has concern (none_detected/low/elevated/high/undetermined), completeness
(complete/partial/not_assessed), method/version, rationale, uncertainties,
contributing_finding_ids and conflicting_evidence_ids. No numeric risk score,
weights, probability, or inferred cleanliness exists in v1. Correlated indicators
must be explained/deduplicated by the eventual qualitative method, not silently
added into a numeric score. The contract defines output shape, not that algorithm.

Report sections distinguish verified byte facts, analyzer indicators, derived
hypotheses, analyst context, conflicting/missing evidence, inspection failures,
coverage and assessment. All findings reference existing scoped evidence and carry
an explanation and at least one limitation. Coverage results must exactly account
for the frozen application coverage_plan; workers cannot invent targets or omit
required inspections. A failed outcome requires a diagnostic; limit_exceeded
requires recorded limits. completed requires nonempty planned coverage with every
outcome completed. partial requires a known gap; failed/cancelled/interrupted
snapshots cannot claim complete coverage or a determined final assessment.

Every snapshot requires the literal notice “Absence of indicators does not
establish safety.” That statement remains even when no finding exists. Version
manifest and configuration digest explain the effective rules/limits. Snapshot
digest uses the exact canonical content excluding its own digest field.
SnapshotLedger is an in-memory test oracle for immutability, not a storage engine:
identical repeats return the same bytes; altered snapshots for an existing run
fail; reanalysis creates a new run/snapshot and leaves historical bytes intact.

HumanReport is an eight-section plain-untrusted-text document model bound to the
snapshot ID/digest. Its section order and evidence/finding references are checked.
RenderedReport describes byte length/digest, media type and renderer version for
a future plain-text/HTML artifact. Boolean escaping/inert flags are requirements,
not proof that a renderer is safe. Actual escaping, defanging, CSP, downloads and
real-browser behavior require later integration tests. No production UI/renderer
was implemented here.

## Capability/version manifest

The manifest records app/API/protocol versions, pinned worker image digest, parser
and analyzer versions, ruleset, configuration/profile identity/version/digest,
supported MIME features and image codecs, qualified profiles, effective resource
limits, and qualified/unsupported/disabled/not_qualified capability rows. Identify,
extract and inspect are separate operations. Package installation alone never
authorizes advertising availability. A qualified row requires a known analyzer,
qualification record ID and qualified selected profile; the deployment must
independently establish that qualification evidence and image identity. Structural
checks cannot manufacture it. Reference fixtures advertise only a synthetic test
profile, never real MIME/QR/attachment capabilities. Disk I/O is unavailable in
the tested runtime; no contract may turn it into an enforced promise.
