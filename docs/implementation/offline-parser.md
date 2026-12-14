# Offline parsing and evidence implementation

Batch 1 adds working software behind a separately selected descriptor namespace,
`urn:phishkeen:descriptors:1.0.0`. API, IPC, lifecycle, transformation and evidence
envelopes remain v1.0.0. Existing schemas and fixtures are not migrated or rewritten.

## Descriptor contract

The generated schema is [descriptors.schema.json](../contracts/descriptors/v1/descriptors.schema.json).
Its source is `phishkeen_parser/schema.py`; regenerate it with
`python -B tools/build_descriptor_schema.py`. Tests compare the generated artifact
with its source and validate Draft 2020-12 structure.

`ParsedMessage` identifies the original SHA-256/byte length, frozen parser-policy
SHA-256, parser/Python versions, root part, retained part IDs in depth-first preorder, outcome, explicit
completeness/truncation, reason codes, and observed limits. Top-level headers live
in the root `MimePart`; their order is preserved rather than duplicated.

Each `MimePart` has a deterministic child-index path: root `[]`, first child `[0]`,
its second child `[0,1]`. Local part IDs are `part:root`, `part:0`, `part:0.1`.
These identify observations within the descriptor, never storage paths or domain
IDs. Parent/child references must agree, children are contiguous from zero, and
the complete inventory must be in preorder. The root counts as one part at depth
zero; embedded messages count as child parts too.

Headers preserve original name spelling and ordered, case-insensitive occurrence
numbers starting at zero. Local header IDs are `<part-id>/h<ordered-index>`.
`raw_value_base64` preserves the exact bytes after the colon through the final
value byte, including leading whitespace, folding and original intervening line
endings, excluding the final line terminator. Base64 must use its canonical padded
form. `decoded_value` is a separate Unicode observation, nullable on failure or
budget refusal; decode defects are retained. CRLF, LF and CR line endings are
recognized. No original-byte offsets are inferred from parser objects.

Declared content type, disposition, transfer encoding and decoded filename are
separate nullable metadata. Original header syntax remains in the header record.
The effective type records MIME defaults explicitly. Mixed/alternative/digest
containers, plain/HTML identification, attachment metadata and unencoded embedded
messages are inventoried. Unknown message subtypes, encoded containers, ambiguous
structural headers and malformed boundaries have explicit incomplete outcomes.
Payload transfer decoding, charset body extraction, decryption, archive expansion,
attachment execution, HTML rendering, URL requests and enrichment are not performed.
An opaque/attachment inventory means identification only; content is uninspected.

`complete` describes this inventory operation, never safety, sender authenticity
or attachment-content coverage. Defects prevent complete status. `truncated` means
the implementation deliberately omitted observations due to a budget; a missing
closing boundary alone is partial without a claim that source bytes were truncated.
Limit-exceeded inventories retain only an internally consistent observed prefix.
Limit records bind to the selected policy. Parser failures can return a failed
message descriptor without a root part; process loss is app-owned failed coverage.

Descriptor bytes use existing PK-JSON1 canonical JSON. Bundle objects carry exact
lengths, lowercase SHA-256 and base64 bytes. Before graph construction the app
checks outer byte ceilings, JSON depth/duplicate keys, closed schemas, versions,
lengths, hashes, canonical encoding, input identity, policy digest, budgets, header
occurrences, tree relationships and completeness. Hash verification establishes
byte identity; every parsed/MIME evidence node remains `analyzer_reported`.

## Parser and containment choice

Python's full `BytesParser`/`BytesFeedParser` builds a message tree; incremental
feeding does not itself bound tree allocation. This implementation instead uses
`BytesHeaderParser` only after bounded header scanning, and traverses MIME body
spans with its own guarded delimiter scanner. Guards run before constructing a
child or decoding another header block. It conservatively refuses structures it
cannot reliably inventory. [Python parser documentation](https://docs.python.org/3.14/library/email.parser.html).

The public offline workflow uses a fresh Linux subprocess with bounded nonblocking
pipes, an absolute parent watchdog, cancellation polling, output ceilings, and
unconditional kill/reap. The child applies address-space, CPU-seconds, file-size,
core-file and open-file limits before reading/parsing source bytes. A real memory
allocation refusal is tested. [Python resource documentation](https://docs.python.org/3.14/library/resource.html).

This does not isolate hostile code from the host filesystem or networking. It is
not the three-container deployment, a no-IP sandbox, cgroup containment or a trusted
provisioning mechanism. Process-group cleanup covers descendants staying in that
group; a descendant deliberately starting another session needs the production
boundary. No attachment/program is launched. `Popen` startup and uninterruptible
kernel I/O are not claimed to have a mathematical hard cancellation bound.

## Existing ResourceLimits ownership audit

This table records the Batch 1 offline boundary. Batch 2 adds a separate live
binding in `phishkeen_app.config`, `phishkeen_runtime.session` and the trusted
controller: retained descriptor reservations, proactive analysis deadlines and
verified memory/swap/PID/CPU cgroups are now exercised in the local container
installation. The standalone offline harness still makes only the claims below.
See the [Batch 2 report](../../BATCH2_IMPLEMENTATION_REPORT.md) for tested images,
runtime probes and the remaining disk-I/O limitation.

| Frozen field | Owner / enforcement point | Limit outcome / status |
|---|---|---|
| `raw_input_bytes` | InputStore actual-byte counting; IPC assignment before mutation; parser before traversal | Upload refusal / `INPUT_LIMIT`; implemented |
| `derived_bytes` | IPC object reservations; production descriptor-policy adapter must select retained budget no greater than this field | `OUTPUT_LIMIT`; IPC implemented, live adapter pending |
| `object_count` | IPC offers before allocation; descriptor policy caps parts at 254, leaving raw + parsed objects within v1 graph cap | `OBJECT_COUNT`; offline graph cap and IPC implemented |
| `mime_depth` | Guarded parser before child construction; app validates result paths | Partial inventory with `mime_depth`; implemented for selected parser policy |
| `mime_parts` | Guarded parser before next part; app checks inventory size | Partial inventory with `mime_parts`; implemented for selected parser policy |
| `image_pixels` | Future image decoder, before pixel allocation | No image decoding in this batch; production integration requirement |
| `analysis_ms` | IPC absolute deadline from assignment, checked on incoming work; independent offline parent watchdog | `ANALYSIS_TIMEOUT` / app-owned limit coverage; implemented, live proactive timer pending |
| `memory_bytes` | Offline child RLIMIT_AS before source read; production cgroup memory policy remains necessary | Failed parser/process coverage; address-space backstop tested, production RSS/swap containment pending |
| `pids` | Production worker cgroup | Not claimed by this offline process harness; live integration requirement |
| `cpu_millicores` | Production worker cgroup quota | Not claimed; RLIMIT_CPU bounds total CPU seconds, not CPU rate |
| `disk_io_throttling` | Qualified runtime/deployment | Historical WSL runtime says unavailable; no enforcement claim |

The offline profile is a distinct immutable `ParserPolicy`, frozen by digest in
the parsed descriptor. It is not silently inserted into the old Run manifest.
Production binding must take the tighter values from the Run and parser policy;
live dispatch remains unavailable until that adapter and trusted lifecycle exist.

## Additional parser/transport budgets

| Budget | Enforcement |
|---|---|
| Header bytes per part | Bounded line scan before copying/parsing header blocks |
| Header count per part | Stop before constructing the next occurrence |
| Raw/decoded header value bytes | Before retaining header value / after bounded header decoding |
| Cumulative metadata bytes | Reserve before another part; refuse/drop over-budget retained headers |
| Retained descriptor bytes | Policy reserves message overhead above metadata; app independently checks every materialized descriptor |
| Output transport bytes | Parent counts bytes as received, before JSON/base64 expansion |
| Upload idle/absolute deadlines | Existing InputStore checks plus CancellableSocketStream readiness/deadline loop |

The default profile is an explicitly named development reference, not production
qualification. Metadata accounting is conservative and may stop before the exact
byte ceiling. Structural budgets do not certify semantic correctness.

`CancellableSocketStream` demonstrates cancellation of real stalled AF_UNIX reads
and certifies stream EOF through peer write shutdown. InputStore still checks
actual bytes and expected length. Arbitrary synchronous file-like streams remain
non-cancellable during a blocking `read`; this abstraction is not HTTP request-body
completion handling. Production HTTP adapters remain independent work.

## Offline evidence lifecycle

`investigate()` performs admission → hash → unlinked app-owned temporary storage →
fixed-command parser subprocess → strict descriptor admission → graph/coverage
validation → context cleanup. Application IDs are generated only in the adapter;
worker local labels never become domain IDs or paths. Transformations use the
existing `parse_message` and `select_mime_part` catalog and relationship locators.

The graph has one verified-byte raw root and analyzer-reported derived nodes.
The frozen coverage plan targets MIME inventory of the original message. It
makes no attachment-content or risk-assessment claim. On timeout, cancellation,
output overflow or process failure, app-owned coverage records the known gap.
Malformed/inconsistent/unauthorized result bundles are rejected and cleaned up.

Objects remain `finalized_unreferenced`, since no durable database commit occurred.
Descriptor bytes are independently verified before admission. References are
revoked and owned temporary files/directories removed on normal or exceptional
exit. Python memory zeroization, secure erasure, power-loss durability, startup
reconciliation and database persistence are not claimed.
