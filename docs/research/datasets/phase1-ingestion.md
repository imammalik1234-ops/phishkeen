# Phase 1 ingestion

The offline standard-library utility `scripts/ingest_nazario.py` ingests only
the files explicitly registered in `nazario-sources.json`. It checks each source
against both the registration checksum and metadata audit schema 2, verifies
every retained record hash and record coverage, and checks source hashes again
after reading. It refuses sources inside the repository. No source is modified.

## Data stages and provenance

- Raw: original Downloads files, outside Git, never copied or rewritten.
- Intermediate: ignored `data/ingestion/phase1/intermediate/emails.jsonl`,
  containing extracted subject/body text, original Message-ID header values,
  complete audit metadata, source filename/checksum, one-based original record
  number, extraction flags and source-label provenance.
- Processed: ignored `data/ingestion/phase1/processed/emails.jsonl`, containing
  normalized subject/body, the same provenance and audit flags, and duplicate
  comparison hashes. Original IDs remain recoverable from the intermediate
  records using `record_id` (`filename:original_record_number`).
- Run summary: ignored `data/ingestion/phase1/summary.json`. A metadata-only copy
  is published at `reports/dataset-inspection/phase1-ingestion-summary.json`.

All 883 actual emails are retained, including empty or failed text extraction.
The known internal mailbox record is excluded according to the pinned audit,
not a new content-based filter. Missing dates/IDs, all Date headers, timezone
assumptions and date conflicts remain in `audit_metadata`; no dates are repaired.
Source-provided labels and their provenance remain separate from the null future
validation decision. The manifest records that labels may contain errors.

## Extraction and normalization decisions

The Python email parser builds an in-memory MIME structure. It does not execute
code or render HTML. Attachment nodes (including text attachments or named
inline parts), `message/*` nodes, and their children are skipped before payload
decoding. No attachment files are written, decompressed or externally opened.
Parser construction can still recognize structure inside attached messages;
their text is not selected or decoded by extraction.

Only unnamed inline `text/plain` and `text/html` bodies are decoded. For each
multipart/alternative, prefer the first usable branch containing plain text;
otherwise choose its first nonempty extracted branch. A branch with empty plain
text can still win, so `empty_body` remains a review flag. Selected mixed-part
body text is joined with newlines. HTML uses an inert text parser, suppresses
script/style/noscript/template content, ignores attributes and URLs, and decodes
character entities. No network requests occur. This is text extraction, not a
complete browser visibility model; do not render extracted content as HTML.

Use the declared charset strictly; absent charset assumes UTF-8. Unknown or
invalid charset decoding falls back to UTF-8 replacement and is flagged. MIME
parser defects are recorded by class name without logging sensitive payloads.
Processed text applies Unicode NFKC and collapses whitespace while preserving
case. Intermediate text retains decoded pre-normalization content. No stemming,
URL rewriting, token removal, date fixing or inferred labels are applied.

Records above 32 MiB are retained as metadata-only with `record_over_limit`.
Inline text parts above 2 MiB decoded bytes are skipped and flagged. Traversal
is limited to depth 30. These checks do not sandbox Python's parser or fully
bound pre-decoding memory: record bytes are parsed in memory, and transfer
decoding occurs before the text-size check. Parser failures retain metadata and
flag `message_parse_failed`. Original IDs cannot be recovered by this extraction
for oversized or failed records; their audit hashes and raw-file positions remain.

## Duplicate qualification

All retained records are compared across both collections independently of IDs:

1. Raw SHA-256 equality means identical message-record bytes excluding the MBOX
   separator; line endings and trailing blank lines remain significant.
2. Normalized-content SHA-256 equality compares the JSON pair of case-folded,
   normalized subject and body. It ignores transport headers and attachments and
   does not prove full-email identity. Empty bodies are excluded from this group.
3. Near candidates use sets of consecutive three-word Unicode `\w+` shingles
   over case-folded subject/body, with exact Jaccard similarity at least 0.85.
   Compare every eligible pair after a safe set-size upper-bound filter; omit
   identical normalized-content pairs and empty/short text. Report pair scores.

These are review candidates, with no deletion, clustering decision or relabelling.
Near matches can be false positives or miss semantic equivalents. Comparison is
quadratic and intended for this 883-record scope. NFKC, whitespace and case
normalization can collapse distinctions. Do not use these groups as validation
decisions or assume identical attachments.

## Reproduce from Windows CMD

From the repository root:

```bat
"%LOCALAPPDATA%\Python\pythoncore-3.13-64\python.exe" -m unittest discover -s tests -v
"%LOCALAPPDATA%\Python\pythoncore-3.13-64\python.exe" scripts\ingest_nazario.py "%USERPROFILE%\Downloads\phishing-2024.txt" "%USERPROFILE%\Downloads\phishing-2025.txt"
```

Output must be a new directory under ignored `data/`. Existing output is refused
to preserve prior runs. To reproduce after the first run, append
`--output data\ingestion\phase1-repeat` (or another unused name). Neither raw
sources nor private generated JSONL should be force-added to Git. Intermediate
and processed text contain unredacted email content and require restricted local
handling. Git ignore rules prevent routine staging, not deliberate force-adds.

Runs contain no timestamp; ordering is deterministic. The summary pins manifest,
audit and utility hashes plus the Python version. Same inputs/code/runtime should
produce byte-identical files. Changes to Python's email parser can affect output.

## Execution findings

Executed against both originals on 2026-11-16 using Python 3.13.17. Retained 402
emails from 2024 and 481 from 2025; source hashes matched before and after.
Found zero raw-byte duplicate groups, 42 normalized-content duplicate groups and
101 near-duplicate pairs. Nothing was removed or relabelled.

Extraction flags: 260 records assumed UTF-8 for at least one body part, three
required charset fallback, seven had MIME defects and one had an empty body.
No record/text/depth limits or message parse failures were triggered. Counts
refer to records, not individual parts. The previous year anomalies, missing
metadata and record 332's agreeing repeated Date headers remain unchanged.

All 12 synthetic tests passed (six metadata-audit and six ingestion tests).
Python compilation and whitespace checks passed. A second complete ingestion
produced byte-identical intermediate JSONL, processed JSONL and summary JSON.
Git ignore checks confirmed that both private content files are excluded.

Review flagged extraction failures/defects and candidate duplicates before any
future validation decisions. Phase 1 does not train models or change the source
strategy. No dependencies were added, and no commit or push was performed.
