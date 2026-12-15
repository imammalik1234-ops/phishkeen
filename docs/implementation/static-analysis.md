# Offline threat-analysis implementation

Batch 3 started after the owner's functional acceptance of Batch 2 on 15 December
2026. The scope carried from the approved Batch 2 direction is advanced URL, QR,
impersonation and attachment analysis plus runtime reliability. The
[release ledger](release-qualification.md) retains outstanding release gates.

## Static rule foundation

`phishkeen_analysis` defines a closed, versioned rule/analyzer catalog. Findings
are indicators with explicit limitations, not a malicious/safe classification.
The first milestone adds standalone engines; worker/application integration is
subsequent work and is not advertised as available merely because code exists.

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

Raster/QR implementation will follow the restricted image reader APIs documented
by [Pillow](https://pillow.readthedocs.io/en/stable/reference/Image.html) and
[ZXing-C++](https://github.com/zxing-cpp/zxing-cpp/blob/master/wrappers/python/README.md).
Native image decoding must remain inside the disposable resource-limited child;
package availability alone cannot qualify an image codec or QR coverage.

Work was subsequently paused with an unfinished pipeline/IPC integration. See the
[end-of-session handoff](../../BATCH3_SESSION_CHECKPOINT.md) for exact test results,
the remaining runtime failure, UI gaps, shutdown state and resume instructions.
