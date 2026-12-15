# Offline threat-analysis implementation

Batch 3 started after the owner's functional acceptance of Batch 2 on 15 December
2026. The scope carried from the approved Batch 2 direction is advanced URL, QR,
impersonation and attachment analysis plus runtime reliability. The
[release ledger](release-qualification.md) retains outstanding release gates.

## Static rule foundation

`phishkeen_analysis` defines a closed, versioned rule/analyzer catalog. Findings
are indicators with explicit limitations, not a malicious/safe classification.
The first milestone added standalone engines. The resumed implementation connects
them through the fixed analysis subprocess, authenticated worker transport and
application-owned report graph. Availability remains subject to the image-specific
qualification evidence; package installation does not establish qualification.

- URL inspection parses HTTP(S) authorities, validates IDNA and ports, identifies
  user information, IP literals, cleartext transport and internationalized names,
  and compares the exact hosts of visible URL text and HTML targets. IDNs and
  Reply-To differences alone are informational. No domain reputation or
  registrable-domain comparison is inferred. Ambiguous backslashes/control
  characters/percent-encoded hosts fail parsing rather than being repaired.
- HTML tokenization is inert and bounded by input and link limits. No document
  rendering, script execution, remote loading or URL visitation occurs.
- Sender consistency inspects From/Reply-To/display-address disagreement and bidi
  controls. It does not verify SPF/DKIM/DMARC or trust imported authentication
  claims. Missing/ambiguous fields remain explicit gaps.
- Attachment inspection recognizes selected signatures and executable suffixes,
  double extensions, literal PDF action names, and ZIP central-directory paths,
  declared encryption/expansion and Office VBA member names. No member is
  extracted, decompressed or executed. OOXML ZIP containers are not labelled a
  declaration mismatch merely because they have an Office media type. ZIP member
  contents, PDF stream/semantic analysis and unknown formats remain uninspected.

These rules have synthetic adversarial regression, not real-world detection
effectiveness qualification. The current fixed limits and offline worker trust
boundary remain authoritative; no network enrichment or ML loading is introduced.

Raster/QR implementation follows the restricted image reader APIs documented
by [Pillow](https://pillow.readthedocs.io/en/stable/reference/Image.html) and
[ZXing-C++](https://github.com/zxing-cpp/zxing-cpp/blob/master/wrappers/python/README.md).
Native image decoding must remain inside the disposable resource-limited child;
package availability alone cannot qualify an image codec or QR coverage.

## Evidence and qualitative concern

Every inspected leaf has materialized transfer-decoded bytes. Supported text has
a separate UTF-8 representation; extracted URLs and normalized domains are
separate child objects. PNG/JPEG decoding creates a `raster_image` byte object:
`PK-GRAY1\0`, two unsigned 32-bit network-order width/height values, then exactly
width times height grayscale L8 bytes. A decoded UTF-8 QR payload is a child of
that raster, and any extracted URL is a child of the QR payload. Binary/non-UTF-8
QR payloads are explicitly uninspected under the text-only v1 QR contract.

The private child has no broker keys or inherited channel. The broker and app
validate a closed output envelope, ordered candidates, registered transformations,
known rule statements/severities and exact planned coverage. Only the app assigns
domain IDs and commits objects, graph, findings and immutable report together.
Observations remain analyzer-reported even after independent byte hashing.

The `static-rule-concern` method uses the highest concern-bearing static rule;
it does not add findings or treat correlated URL/header observations as votes.
Informational IDNs/Reply-To differences alone do not raise concern. Completed
selected inspections with no concern-bearing matches produce `none_detected`,
explicitly limited to that scope. Incomplete inspections without positive rules
produce `undetermined`; interrupted/cancelled/failed runs remain undetermined.
Positive concrete observations can remain visible alongside partial coverage.
No concern label is a probability, safety verdict or sender-authenticity claim.

Views escape text, expose invisible display controls, cap previews at 8,192
characters, link findings to scoped evidence and parents, and keep binary/raster
objects metadata-only. Historical JSON descriptor views and immutable snapshots
remain supported; email HTML, raster decoders and extracted URLs never become
active browser content.

## Limits and release gates

The profile retains 4 MiB input, 128 MIME parts, 512 KiB derived bytes and the
15-second whole-run analysis budget. Static processing additionally bounds encoded
leaf bodies to 64 KiB, derived static bytes to 192 KiB, extra objects to 96,
findings to 64, URLs per text part to 32, pixels to 262,144, image dimensions to
2,048 and emitted QR symbols to eight. PNG/JPEG are single-frame only. The native
reader's work remains bounded by pixels and the external process deadline; the
emitted-symbol cap does not interrupt an in-progress native call. Limit/unsupported
gaps produce truthful incomplete coverage. ZIP directories are inspected without
extracting member data; PDF active-name observations are lexical only.

The preserved [15 December handoff](../../BATCH3_SESSION_CHECKPOINT.md) records the
unfinished checkpoint and its original failure. The 16 December resume separates
valid-From complete fixtures from missing-From partial fixtures and asserts all
five analyzer coverage records through real sockets and durable storage.
