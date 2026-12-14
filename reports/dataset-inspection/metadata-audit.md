# Second-stage MBOX metadata audit

Audited locally on 2026-11-16 using Python 3.13.17. The JSON report contains
per-record metadata and duplicate-pair comparisons. Both source files were opened
read-only; SHA-256 checksums before and after each audit matched. No records were
deleted, corrected, or relabelled. No source datasets were copied into the repository.

## Findings

| Collection | Emails | Missing dates | Unparseable dates | Out-of-year dates | Missing IDs | Repeated-ID occurrences |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| phishing-2024.txt | 402 | 2 | 0 | 1 | 7 | 1 |
| phishing-2025.txt | 481 | 3 | 0 | 1 | 5 | 6 |

Record numbers are one-based MBOX positions, including internal mailbox records.
The 2024 collection's record 1 is internal and excluded from email counts.

- Out-of-year dates: 2024 record 39 has `2030-07-25T00:00:00+08:00`;
  2025 record 14 has `2024-11-11T03:32:42+01:00`.
- Missing dates: 2024 records 305, 386; 2025 records 211, 448, 463.
- Missing IDs: 2024 records 40, 49, 127, 229, 233, 268, 315;
  2025 records 30, 448, 458, 461, 463.
- Seven groups share an ID, each containing two records. No IDs repeat across
  collections. The within-file pairs are 2024: 401/403; 2025: 60/61,
  116/118, 117/119, 183/185, 376/377, 452/453.
- All seven pairs have different message-record byte hashes excluding the MBOX
  separator. There are zero pairs classified as
  `identical_message_record_bytes_excluding_mbox_separator` among records sharing
  an ID. Each pair matches on
  normalized subject and parsed UTC date, and sender hashes. Recipient hashes
  also match except for 2025 pair 452/453, whose recipient metadata is absent
  (comparison is unknown, not a match).
- Six 2024 records and one 2025 record lack a date timezone. UTC is assumed only
  for comparisons, and each assumption is explicitly flagged in the JSON.
- 2025 record 332 contains two Date headers. Both are valid and parse as
  `2025-08-17T23:24:14-03:00`, corresponding to
  `2025-08-18T02:24:14+00:00` in UTC. Their unfolded, stripped value hashes
  agree; neither requires a timezone assumption. The record is explicitly
  flagged as having multiple Date headers, with no value or instant conflict.
  This is a repeated header, not conflicting date evidence.
- No other multiple-Date records and no multiple-Message-ID records were found
  in either collection. Parsing every Date header revealed no additional
  invalid or out-of-year dates. The 2024 collection has 400 Date headers
  (399 valid, one out-of-year); 2025 has 479 (478 valid, one out-of-year).
  Records without any Date header remain counted as missing at record level.

## Method and limitations

The expected year is the first standalone four-digit 19xx/20xx year in the
filename. Unknown years disable the year check. Year comparisons use the parsed
header's local year, before UTC conversion. This is a collection-membership
assumption, not evidence that an email date is truthful or that an out-of-year
record is incorrectly labelled.

Only outer message headers are parsed. Bodies and attachment payloads are never
decoded, extracted, opened separately, or executed. Stored bytes are streamed
through SHA-256, without MIME parsing. Message hashes exclude the MBOX `From `
envelope line but include all subsequent stored bytes, including line endings
and inter-record blank lines. Thus exact-byte equality is narrowly defined;
different bytes may reflect transport headers or serialization differences.
No claim of semantic equivalence or attachment equality is made. Records without
a shared ID are not searched for content duplicates.

MBOX boundaries follow Python mailbox's unescaped `From ` line convention. A
malformed body containing such a line could be split; escaping is not repaired.
Counts agree with the original structural inspection. Before/after file hashes
detect source changes during processing; they do not replace a filesystem snapshot.

Subjects use Unicode NFKC, whitespace collapse and case folding, then SHA-256
over the JSON list of normalized Subject headers (or null when absent). RFC
encoded header words are decoded by the header parser; MIME payloads are not.
Sender hashes cover From/Sender; recipient hashes cover To/Cc/Bcc. Addresses are
normalized, sorted and hashed as a JSON list, excluding display names. This can
collapse distinctions such as address case and recipient-header roles; these
hashes are comparison aids, not identity proofs.

JSON schema version 2 preserves every Date header in order, with a one-based
header index, unfolded/stripped value hash, parsing status, parsed local date,
UTC instant and timezone-assumption flag. Blank values are missing; nonblank
unparseable values are unparseable. No raw Date text is reported. Separate flags
identify multiple headers, different unfolded values, and different successfully
parsed UTC instants. No instant conflict does not prove that all headers parse:
each header status must also be checked.

Every Message-ID header is preserved as an ordered SHA-256 entry (null for
blank values), using unfolded, stripped text with case preserved. Separate flags
identify multiple headers and conflicting values, including blank versus nonblank.
Every distinct nonblank identifier participates in duplicate grouping across
records and files. Repeating the same identifier inside one record does not
inflate duplicate record counts. Missing-ID counts mean no nonblank identifier
in any header. Identifier syntax is not validated or repaired.

For compatibility, scalar date fields, `date_status_counts`, and pairwise
`metadata_matches.date_utc` still describe the first Date header. The scalar
`message_id_sha256` describes only the first identifier; it no longer controls
duplicate grouping. Consumers must inspect the complete per-header lists and
multiple/conflict flags before drawing conclusions about ambiguous records.
`all_date_header_status_counts` counts actual headers, excluding absent headers.
Missing comparison values are null and yield unknown comparisons.

Duplicate classification `identical_message_record_bytes_excluding_mbox_separator`
means SHA-256 equality of the message-record bytes after excluding the MBOX
separator line. Different hashes are classified as `shared_id_different_bytes`.
These classifications do not correct or relabel the underlying email records.

Reports contain no subject text, email bodies, raw addresses or raw Message-IDs.
Unsalted hashes support reproducibility but are pseudonymous, not anonymous:
guessable values may be recovered by dictionary comparison. Treat reports as
research metadata and control their distribution.

## Recommended next actions

Retain all records unchanged. Review the two year anomalies against trusted
collection provenance before deciding any treatment. Record 332's two Date
headers agree; retain its structural flag without choosing or removing a header.
Keep missing metadata and timezone assumptions flagged. Investigate repeated-ID
pairs only through a separately approved, safe review process; metadata agreement
does not justify automatic deduplication. No model training or dataset strategy
changes were performed.

## Reproduce from Windows CMD

Run from the repository root with the installed interpreter used for this audit:

```bat
"%LOCALAPPDATA%\Python\pythoncore-3.13-64\python.exe" -m unittest discover -s tests -v
"%LOCALAPPDATA%\Python\pythoncore-3.13-64\python.exe" scripts\audit_mbox_metadata.py "%USERPROFILE%\Downloads\phishing-2024.txt" "%USERPROFILE%\Downloads\phishing-2025.txt"
```

The script uses only the standard library. No repository virtual environment or
existing test framework was present. Six synthetic unittest tests passed,
covering date categories, internal-record traceability, privacy, source
preservation, normalized comparisons, exact versus shared-ID duplicates within
and across files, absent files, ambiguous filenames, and payload-access prevention.
Additional coverage verifies every Date header (including valid, blank, invalid,
out-of-year, equivalent instants and conflicts), agreeing/conflicting/blank
Message-ID headers, grouping by secondary IDs, and identical message-record
bytes with different MBOX separator lines.
Python compilation and `git diff --check` passed. No commit or push was made.
