# Phase 1 record qualification

## Scope and decision rules

Qualitatively inspected the original inline email text and MIME/HTML structure for all 11 flagged records, then compared it with the saved Phase 1 extraction. The qualitative review was conducted by the assistant. On 2026-11-16 (Asia/Singapore), the project owner explicitly approved all four specified treatments in this conversation. Approval covers retention and the specified body-text training exclusion; it does not independently validate source labels or establish general training eligibility. Decisions are recorded in this report and its JSON companion; stored source and extracted records remain unchanged.

Usable means coherent substantive body text remains available despite the noted defect. Partially usable means readable portions remain but fidelity, completeness or intrusive noise limits use. Unusable means no usable body text is available under the present text-only policy. These decisions do not certify label correctness, lossless recovery, or readiness for all future tasks.

## Outcome

**7 usable; 3 partially usable; 1 unusable for body-text analysis.** All source records and labels remain unchanged. The four treatment decisions for 2024:53, 2024:67, 2024:386 and 2025:132 are human approved; the treatment-approval gate is closed. The other seven have a text-usability decision with their existing defect flags retained; minor uncertainties are still listed below.

| Original source record | Text qualification | Manual resolution required | Severity |
| --- | --- | --- | --- |
| phishing-2024.txt:385 | usable | no for text usability | low |
| phishing-2024.txt:386 | partially usable | no; human-approved retention | moderate |
| phishing-2024.txt:53 | partially usable | no; human-approved retention | moderate |
| phishing-2024.txt:67 | partially usable | no; human-approved retention | moderate |
| phishing-2025.txt:104 | usable | no for text usability | low |
| phishing-2025.txt:132 | unusable | no; human-approved exclusion from body-text training | high_for_body_text |
| phishing-2025.txt:260 | usable | no for text usability | low |
| phishing-2025.txt:262 | usable | no for text usability | low |
| phishing-2025.txt:396 | usable | no for text usability | low |
| phishing-2025.txt:413 | usable | no for text usability | low |
| phishing-2025.txt:421 | usable | no for text usability | low |

## Record decisions

### phishing-2024.txt:385

**usable.** The account-verification prose and instructions remain coherent. The single replacement character represents punctuation within a contraction rather than a lost word; the text remains usable for lexical body analysis.

Evidence: The declared UTF-8 plain part contains one invalid single byte (0x92), consistent with a CP1252 apostrophe. The separate HTML alternative strictly decodes as UTF-8 without replacements. The selected plain body has 591 processed characters; it was not substituted.

Unresolved: Plain-part source encoding is inconsistent with its declaration; exact punctuation remains uncorrected.

Treatment: Accept text usability with its encoding flag retained. Do not substitute alternatives or correct punctuation without a separate authorized change.

### phishing-2024.txt:386

**partially usable.** Readable transaction-related fragments survive, but numerous obfuscation-like letter sequences interrupt words and sentences. Nonempty, correctly decoded text is not the same as a clean readable body.

Evidence: The multipart container incorrectly declares Base64 transfer encoding; its selected child independently passes strict Base64/UTF-8 decoding. The 3053-character extracted body contains no replacement characters. Original HTML contains display:none, visibility:hidden and transparent-color declarations; the extractor does not implement a CSS visibility model.

Unresolved: Exact visually intended text is not established without a separate safe visibility analysis; Whether and how to handle source obfuscation remains undecided.

Treatment: Retain partial usability. Propose a separate static HTML visibility/obfuscation qualification task with synthetic tests before changing extraction; do not render HTML or remove tokens here.

### phishing-2024.txt:53

**partially usable.** The notice remains understandable, but eleven replacement characters damage accented words and a symbol in 361 processed characters. The source has no declared charset. The damage extends into meaningful prose, not just formatting.

Evidence: All eleven failing single-byte spans are consistent with a Western single-byte encoding. A diagnostic CP1252 interpretation yields coherent accented text; this is an encoding hypothesis, not authoritative identification or a saved correction.

Unresolved: Authoritative source charset is unknown; Encoding-fidelity warning remains; retention with partial fidelity is human approved.

Treatment: Retain unchanged; human approval accepts partial usability with the encoding-fidelity warning preserved. Any encoding correction requires a separate change.

### phishing-2024.txt:67

**partially usable.** Coherent verification-related paragraphs, an action request and a closing assistance sentence are present. The outer multipart closing boundary is absent, so usable observed text cannot certify complete original message coverage.

Evidence: The selected HTML child strictly decodes from Base64 and UTF-8; 861 processed characters contain no replacement characters. CloseBoundaryNotFoundDefect affects the outer container.

Unresolved: Whether the source was truncated or merely lacks a terminator cannot be established from this copy.

Treatment: Retain partial usability and record human acceptance of retention with the MIME-completeness warning preserved; do not invent a missing boundary.

### phishing-2025.txt:104

**usable.** The body request and explanatory prose remain intelligible. The only replacement occurs in the copyright footer, outside the substantive request.

Evidence: No charset is declared. The one invalid byte is 0xA9, consistent with a copyright symbol under CP1252 and other Western encodings. One replacement remains in 340 processed characters.

Unresolved: Authoritative source charset is unknown; footer symbol remains uncorrected.

Treatment: Accept text usability while preserving the fallback flag and original bytes. Do not claim lossless decoding.

### phishing-2025.txt:132

**unusable.** There is no usable extracted body text. The source HTML contains a linked image rather than selectable prose; this is not an empty email or a decoding failure.

Evidence: The 435-character UTF-8 HTML part has seven tags, one image and one link, with no alt/title/aria-label text. Extraction produces only whitespace. No MIME defects or skipped attachments were observed; the image was not fetched or decoded.

Unresolved: Exclusion from body-text model training is human approved; visual content was not assessed.

Treatment: Preserve the record and phishing source label. Record body-text unavailability; record the human-approved exclusion from body-text model training, without image retrieval or OCR.

### phishing-2025.txt:260

**usable.** The extracted prose and requested action remain coherent. The transfer-decoding warning is accounted for by spaces in the inline Base64 text rather than nonalphabet payload corruption.

Evidence: The encoded body contains 5 spaces. Removing whitespace only in diagnostic memory makes strict Base64 validation succeed and yields exactly the parser's decoded bytes. UTF-8 decoding succeeds without replacement characters; 751 processed characters remain.

Unresolved: No additional text-usability uncertainty identified within this review's scope..

Treatment: Accept text usability with the original MIME defect retained. Do not rewrite Base64 or equate this decision with independent source-label validation.

### phishing-2025.txt:262

**usable.** The extracted prose and requested action remain coherent. The transfer-decoding warning is accounted for by spaces in the inline Base64 text rather than nonalphabet payload corruption.

Evidence: The encoded body contains 6 spaces. Removing whitespace only in diagnostic memory makes strict Base64 validation succeed and yields exactly the parser's decoded bytes. UTF-8 decoding succeeds without replacement characters; 681 processed characters remain.

Unresolved: No additional text-usability uncertainty identified within this review's scope..

Treatment: Accept text usability with the original MIME defect retained. Do not rewrite Base64 or equate this decision with independent source-label validation.

### phishing-2025.txt:396

**usable.** The extracted prose and requested action remain coherent. The transfer-decoding warning is accounted for by spaces in the inline Base64 text rather than nonalphabet payload corruption.

Evidence: The encoded body contains 9 spaces. Removing whitespace only in diagnostic memory makes strict Base64 validation succeed and yields exactly the parser's decoded bytes. UTF-8 decoding succeeds without replacement characters; 810 processed characters remain.

Unresolved: No additional text-usability uncertainty identified within this review's scope..

Treatment: Accept text usability with the original MIME defect retained. Do not rewrite Base64 or equate this decision with independent source-label validation.

### phishing-2025.txt:413

**usable.** The extracted prose and requested action remain coherent. The transfer-decoding warning is accounted for by spaces in the inline Base64 text rather than nonalphabet payload corruption.

Evidence: The encoded body contains 9 spaces. Removing whitespace only in diagnostic memory makes strict Base64 validation succeed and yields exactly the parser's decoded bytes. UTF-8 decoding succeeds without replacement characters; 799 processed characters remain.

Unresolved: No additional text-usability uncertainty identified within this review's scope..

Treatment: Accept text usability with the original MIME defect retained. Do not rewrite Base64 or equate this decision with independent source-label validation.

### phishing-2025.txt:421

**usable.** The extracted prose and requested action remain coherent. The transfer-decoding warning is accounted for by spaces in the inline Base64 text rather than nonalphabet payload corruption.

Evidence: The encoded body contains 9 spaces. Removing whitespace only in diagnostic memory makes strict Base64 validation succeed and yields exactly the parser's decoded bytes. UTF-8 decoding succeeds without replacement characters; 799 processed characters remain.

Unresolved: No additional text-usability uncertainty identified within this review's scope..

Treatment: Accept text usability with the original MIME defect retained. Do not rewrite Base64 or equate this decision with independent source-label validation.

## Interpretation of the MIME findings

The five InvalidBase64CharactersDefect records contain only alphabet/padding characters and whitespace in their encoded inline text. Counts of extra spaces are 5, 6, 9, 9 and 9 respectively for 2025 records 260, 262, 396, 413 and 421. Strict validation after diagnostic whitespace removal succeeds and produces byte-for-byte identical decoded body payloads. The saved sources and extraction were not repaired. This narrows the earlier generic decoding concern, without establishing universal lossless email capture.

For 2024 record 386, the significant qualification limit is noisy extracted prose, in addition to the container declaration defect. Static source inspection found hiding/transparent-color CSS directives; exact rendered visibility was not tested. The present extractor intentionally lacks a complete CSS visibility model. A separate static visibility/obfuscation investigation is recommended before proposing extraction changes, with synthetic tests for any demonstrated correction. No tokens or source-provided labels were changed here.

## Integrity, tests and safety

All 11 original message-record hashes matched saved provenance, and fresh body extraction matched the intermediate text exactly. Before/after SHA-256 checks covered both original MBOX files, both intermediate/processed JSONL pairs (including the reproducibility run) and both local run summaries: all eight files were unchanged. Checksum evidence is in the JSON companion.

The existing suite ran with Python 3.13.17: all 12 tests passed. No new tests, dependencies or ingestion changes were necessary for these report-only decisions. No files were committed or pushed. The work did not train models, add datasets, delete records or change validation fields.

Only eligible inline text was transfer-decoded. Attachment nodes and attached messages were skipped before payload access. HTML was inspected as inert source/text, never rendered. No external URL, image or attachment was opened or executed. Diagnostic alternate decoding and whitespace removal took place in memory only. Reports contain no raw addresses, subjects or body excerpts. Diagnostic helper files are under ignored data/qualification; they are not ingestion outputs and must not be force-added to Git.

## Human-approved treatment finalization

On 2026-11-16 (Asia/Singapore), the project owner stated in this conversation:
"I explicitly approve all four proposed Phase 1 treatments."
This is the sign-off evidence; no more precise approval time was supplied.

| Original source record | Archive decision | Body-text training eligibility | Warnings retained | Approval |
| --- | --- | --- | --- | --- |
| phishing-2024.txt:53 | Retain; partially usable | Not established by retention approval | Encoding fidelity | Human approved |
| phishing-2024.txt:67 | Retain; partially usable | Not established by retention approval | MIME completeness | Human approved |
| phishing-2024.txt:386 | Retain; partially usable | Not established by retention approval | MIME completeness and obfuscation | Human approved |
| phishing-2025.txt:132 | Retain in archive | Exclude from body-text model training | Image-only body; no selectable text | Human approved |

The approved exclusion is an eligibility decision in this report and JSON evidence.
All 883 records remain in the archive and current processed dataset. Future
body-text training selection must honor the exclusion of 2025:132. No training
filter or training job was created. Retention of partially usable records does
not establish their training eligibility.

For 2024:386, the MIME-completeness warning means completeness is not certified.
Its observed defect is an invalid multipart transfer-encoding declaration; the
missing closing boundary belongs to 2024:67. The obfuscation warning remains.

### Final Phase 1 status and limitations

**Record review complete; all four treatments human approved; treatment-approval gate closed.**

- All 883 original records and source labels remain intact. Qualifications remain
  seven usable, three partially usable and one unusable for body-text analysis.
- All 12 existing tests passed on 2026-11-16. All eight protected files matched
  the saved integrity evidence before and after approval recording; checksum
  evidence is preserved and supplemented in the JSON companion.
- Encoding fidelity, MIME completeness and obfuscation warnings remain. No repair
  was performed. Label correctness, duplicate-candidate handling and other metadata
  anomalies remain outside this approval; general training readiness is not certified.
- Only the qualification Markdown and JSON were changed as deliverables. Original
  validation fields remain unchanged. No models were trained and no changes were
  committed or pushed.
