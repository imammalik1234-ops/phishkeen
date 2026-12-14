# Phase 1 dataset quality review

## Executive summary

Reviewed all 883 retained records (402 from 2024, 481 from 2025), both intermediate and processed representations, all 42 normalized-text groups (99 records, 86 within-group pairs), and all 101 near-candidate pairs (85 records). Candidate memberships overlap: 165 unique records participate in either duplicate-candidate inventory. No records, labels or dataset files were changed.

All three charset fallbacks contain replacement characters. All seven MIME-defect records yield body text, but source fidelity is not established. The empty-body record is HTML containing a linked image with no selectable text. No extractor failure was demonstrated in the investigated records.

Readiness: suitable for continued controlled quality qualification, but not an unqualified finalized text corpus. Resolve or explicitly accept the extraction issues and document candidate grouping decisions before the next stage that depends on complete text or independent examples. No label validation, automatic deduplication or model training was performed.

## Character encoding

Fallback was UTF-8 with replacement in every case, following a strict UnicodeDecodeError. Counts below refer to the selected processed body, not HTML markup. Nonempty text is available for lexical review, but lost characters make fidelity incomplete; semantic usability is not independently certified.

| Source and original record | Declared charset | Replacement characters / processed characters | Severity and treatment |
| --- | --- | --- | --- |
| phishing-2024.txt:53 | Absent; UTF-8 assumed | 11 / 361 (3.05%) | Moderate; partial text usable, localized loss is material; manual encoding review |
| phishing-2024.txt:385 | UTF-8 on selected plain part | 1 / 591 (0.17%) | Moderate; mostly retained text, verify the lost character and alternative branch |
| phishing-2025.txt:104 | Absent; UTF-8 assumed | 1 / 340 (0.29%) | Moderate; mostly retained text, manual encoding review |

For 2024 record 385, the unselected HTML alternative strictly decodes as declared UTF-8 with zero replacement characters and 604 normalized visible characters. The extractor selects plain text by design, not because it validated which alternative has higher fidelity. Do not silently substitute the HTML branch. For records 53 and 104, the actual source encoding remains undetermined. No guess-based recoding was performed. Replacement characters demonstrate corruption; their low count alone cannot prove that important content survived. No full text is exposed in this report.

## MIME defects

All seven affected bodies exactly match independent re-extraction from the originals. This proves reproducibility, not full source fidelity. Each defect occurred once in the parser; none was confined to an excluded attachment. No attachment payload was decoded or written.

| Source and original record | Defect and location | Body extracted (processed chars) | Impact; severity; manual review |
| --- | --- | --- | --- |
| phishing-2024.txt:67 | CloseBoundaryNotFoundDefect, outer multipart | Yes (861) | Structural/truncation risk, not merely metadata; moderate; yes |
| phishing-2024.txt:386 | InvalidMultipartContentTransferEncodingDefect, outer multipart | Yes (3053) | Invalid container declaration; child UTF-8 text intact in observed extraction; low-to-moderate; yes |
| phishing-2025.txt:260 | InvalidBase64CharactersDefect, selected HTML part | Yes (751) | Direct transfer-decoding tolerance; completeness uncertain; moderate; yes |
| phishing-2025.txt:262 | InvalidBase64CharactersDefect, selected HTML part | Yes (681) | Direct transfer-decoding tolerance; completeness uncertain; moderate; yes |
| phishing-2025.txt:396 | InvalidBase64CharactersDefect, selected HTML part | Yes (810) | Direct transfer-decoding tolerance; completeness uncertain; moderate; yes |
| phishing-2025.txt:413 | InvalidBase64CharactersDefect, selected HTML part | Yes (799) | Direct transfer-decoding tolerance; completeness uncertain; moderate; yes |
| phishing-2025.txt:421 | InvalidBase64CharactersDefect, selected HTML part | Yes (799) | Direct transfer-decoding tolerance; completeness uncertain; moderate; yes |

None of these seven selected bodies contains replacement characters. Base64 tolerance can ignore invalid characters, so zero replacements does not guarantee lossless decoding. Container defects did not prevent extraction, but should not be certified as harmless metadata-only errors. Retain all seven and review parser tolerance/completeness separately; no repair is proposed as part of this task.

## Empty body

**phishing-2025.txt:132** has a multipart/mixed container with one selected UTF-8 text/html part. Its 435 decoded HTML characters contain seven tags, one image and one link, no script/style tags and no alt/title/aria-label text. Extraction returns whitespace (12 characters), which correctly normalizes to an empty body. No MIME defects, charset fallbacks, skipped attachments or other non-text MIME parts were observed.

The email is not empty: it contains linked image content. HTML was extracted; it has no selectable body text under the documented policy. This is an image-based text-coverage limitation, not an observed parser failure. The image was not fetched, opened or decoded. Severity is high for any stage requiring nonempty body text. Manually document body availability and eligibility without changing its source label or silently deleting it.

## Duplicate candidate review

All 42 groups were revalidated against processed subject/body equality, and all 101 near pairs were recomputed using the existing threshold. Zero exact message-record byte groups exist. All 42 normalized groups also have case-sensitive processed subject/body equality: 38 already have exactly equal intermediate text, while groups 1, 2, 23 and 33 become equal after documented NFKC/whitespace normalization. These are text equivalences, not proof of identical full emails.

35 of 42 groups contain different parsed dates; 21 contain different sender hashes. Group 23 crosses collection years. Full message bytes differ even where text matches, so distinct delivery events or repeated campaigns remain plausible. Pairwise date, sender, recipient and shared-ID comparisons, including null for unavailable metadata, are in the JSON companion.

Near pairs were further compared by ordered case-folded word sequences, not just shingle sets. Seven pairs have identical word sequences with punctuation/symbol differences; 18 have small ordered token edits (added plus removed tokens divided by combined token count <= 2%); 76 have larger ordered edits despite similar templates. These are diagnostic buckets, not semantic truth or new dataset labels. A single changed identifier, amount or URL can be important even in a minor-edit pair. No near candidate is certified as a duplicate.

All 101 near pairs have different parsed UTC dates, and none shares an available Message-ID. 22 also have different sender hashes (16 larger-edit, six minor-edit pairs). Dates and metadata provide useful distinctions; all may be genuinely distinct emails. Same words do not establish equivalent intent or delivery. Severity is moderate for corpus qualification and high for any future stage assuming independent examples. Retain all and review group-aware handling separately.

### All normalized-text groups

References use source filename and original one-based MBOX record number. Intermediate equality is equality before normalization. Different metadata counts below are pair counts within each group.

| Group | Record references | Intermediate text identical | Different-date pairs | Different-sender pairs |
| --- | --- | --- | ---: | ---: |
| 1 | phishing-2025.txt:300, phishing-2025.txt:318 | no; normalization-equivalent | 1 | 1 |
| 2 | phishing-2024.txt:344, phishing-2024.txt:347 | no; normalization-equivalent | 1 | 1 |
| 3 | phishing-2024.txt:106, phishing-2024.txt:110 | yes | 1 | 1 |
| 4 | phishing-2024.txt:217, phishing-2024.txt:218 | yes | 1 | 0 |
| 5 | phishing-2024.txt:136, phishing-2024.txt:259 | yes | 1 | 1 |
| 6 | phishing-2024.txt:274, phishing-2024.txt:275 | yes | 1 | 0 |
| 7 | phishing-2024.txt:291, phishing-2024.txt:293, phishing-2024.txt:294 | yes | 3 | 0 |
| 8 | phishing-2024.txt:225, phishing-2024.txt:226 | yes | 1 | 1 |
| 9 | phishing-2025.txt:116, phishing-2025.txt:118 | yes | 0 | 0 |
| 10 | phishing-2024.txt:162, phishing-2024.txt:169 | yes | 1 | 1 |
| 11 | phishing-2024.txt:371, phishing-2024.txt:373 | yes | 1 | 1 |
| 12 | phishing-2025.txt:452, phishing-2025.txt:453 | yes | 0 | 0 |
| 13 | phishing-2025.txt:183, phishing-2025.txt:185 | yes | 0 | 0 |
| 14 | phishing-2024.txt:301, phishing-2024.txt:302 | yes | 1 | 1 |
| 15 | phishing-2025.txt:308, phishing-2025.txt:309, phishing-2025.txt:310, phishing-2025.txt:311 | yes | 6 | 0 |
| 16 | phishing-2024.txt:13, phishing-2024.txt:15 | yes | 1 | 1 |
| 17 | phishing-2025.txt:236, phishing-2025.txt:243 | yes | 1 | 0 |
| 18 | phishing-2025.txt:276, phishing-2025.txt:278 | yes | 1 | 0 |
| 19 | phishing-2024.txt:326, phishing-2024.txt:374 | yes | 1 | 0 |
| 20 | phishing-2025.txt:105, phishing-2025.txt:120 | yes | 1 | 0 |
| 21 | phishing-2025.txt:125, phishing-2025.txt:126 | yes | 1 | 1 |
| 22 | phishing-2024.txt:92, phishing-2024.txt:93 | yes | 1 | 0 |
| 23 | phishing-2024.txt:278, phishing-2024.txt:282, phishing-2024.txt:312, phishing-2025.txt:400 | no; normalization-equivalent | 6 | 6 |
| 24 | phishing-2025.txt:199, phishing-2025.txt:200, phishing-2025.txt:201, phishing-2025.txt:203 | yes | 6 | 3 |
| 25 | phishing-2024.txt:223, phishing-2024.txt:224 | yes | 1 | 1 |
| 26 | phishing-2025.txt:376, phishing-2025.txt:377 | yes | 0 | 0 |
| 27 | phishing-2025.txt:162, phishing-2025.txt:226 | yes | 1 | 1 |
| 28 | phishing-2025.txt:117, phishing-2025.txt:119 | yes | 0 | 0 |
| 29 | phishing-2024.txt:89, phishing-2024.txt:91, phishing-2024.txt:98 | yes | 3 | 3 |
| 30 | phishing-2025.txt:60, phishing-2025.txt:61 | yes | 0 | 0 |
| 31 | phishing-2025.txt:167, phishing-2025.txt:168 | yes | 1 | 0 |
| 32 | phishing-2024.txt:206, phishing-2024.txt:209 | yes | 1 | 0 |
| 33 | phishing-2025.txt:102, phishing-2025.txt:111, phishing-2025.txt:269, phishing-2025.txt:270 | no; normalization-equivalent | 6 | 5 |
| 34 | phishing-2025.txt:131, phishing-2025.txt:133 | yes | 1 | 0 |
| 35 | phishing-2024.txt:401, phishing-2024.txt:403 | yes | 0 | 0 |
| 36 | phishing-2024.txt:37, phishing-2024.txt:51 | yes | 1 | 1 |
| 37 | phishing-2024.txt:292, phishing-2024.txt:296 | yes | 1 | 0 |
| 38 | phishing-2025.txt:27, phishing-2025.txt:35 | yes | 1 | 1 |
| 39 | phishing-2024.txt:90, phishing-2024.txt:97 | yes | 1 | 1 |
| 40 | phishing-2025.txt:415, phishing-2025.txt:428 | yes | 1 | 1 |
| 41 | phishing-2025.txt:138, phishing-2025.txt:139 | yes | 1 | 1 |
| 42 | phishing-2025.txt:279, phishing-2025.txt:281, phishing-2025.txt:282, phishing-2025.txt:283, phishing-2025.txt:287, phishing-2025.txt:289, phishing-2025.txt:291 | yes | 21 | 0 |

### All near-candidate pairs

Buckets: W = same ordered words, punctuation/symbol variation; M = minor ordered token changes; T = similar template with larger content/order differences. Every pair has different UTC dates. Similarity is Jaccard over word-trigram sets; it is not a probability of duplication.

| Left record | Right record | Jaccard | Bucket | Added/removed word tokens | Sender hashes agree |
| --- | --- | ---: | --- | --- | --- |
| phishing-2024.txt:23 | phishing-2024.txt:25 | 0.851485 | T | 7/2 | yes |
| phishing-2024.txt:62 | phishing-2024.txt:73 | 0.948905 | M | 1/2 | yes |
| phishing-2024.txt:75 | phishing-2024.txt:77 | 0.881720 | T | 17/15 | no |
| phishing-2024.txt:92 | phishing-2024.txt:111 | 0.940594 | M | 1/1 | yes |
| phishing-2024.txt:93 | phishing-2024.txt:111 | 0.940594 | M | 1/1 | yes |
| phishing-2024.txt:94 | phishing-2024.txt:95 | 0.940594 | M | 1/1 | no |
| phishing-2024.txt:94 | phishing-2024.txt:100 | 0.940594 | M | 1/1 | no |
| phishing-2024.txt:95 | phishing-2024.txt:100 | 0.940594 | M | 1/1 | no |
| phishing-2024.txt:106 | phishing-2024.txt:121 | 0.923810 | T | 5/4 | no |
| phishing-2024.txt:110 | phishing-2024.txt:121 | 0.923810 | T | 5/4 | no |
| phishing-2024.txt:141 | phishing-2024.txt:142 | 0.893983 | T | 15/14 | yes |
| phishing-2024.txt:141 | phishing-2024.txt:143 | 0.881356 | T | 20/14 | yes |
| phishing-2024.txt:141 | phishing-2024.txt:144 | 0.883853 | T | 19/14 | yes |
| phishing-2024.txt:141 | phishing-2024.txt:145 | 0.901734 | T | 12/14 | yes |
| phishing-2024.txt:141 | phishing-2024.txt:146 | 0.893983 | T | 15/14 | yes |
| phishing-2024.txt:141 | phishing-2024.txt:147 | 0.899135 | T | 13/14 | yes |
| phishing-2024.txt:141 | phishing-2024.txt:148 | 0.904348 | T | 11/14 | yes |
| phishing-2024.txt:141 | phishing-2024.txt:149 | 0.899135 | T | 13/14 | yes |
| phishing-2024.txt:141 | phishing-2024.txt:150 | 0.906977 | T | 10/14 | yes |
| phishing-2024.txt:141 | phishing-2024.txt:151 | 0.888889 | T | 17/14 | yes |
| phishing-2024.txt:142 | phishing-2024.txt:143 | 0.878873 | T | 20/15 | yes |
| phishing-2024.txt:142 | phishing-2024.txt:144 | 0.881356 | T | 19/15 | yes |
| phishing-2024.txt:142 | phishing-2024.txt:145 | 0.899135 | T | 12/15 | yes |
| phishing-2024.txt:142 | phishing-2024.txt:146 | 0.891429 | T | 15/15 | yes |
| phishing-2024.txt:142 | phishing-2024.txt:147 | 0.896552 | T | 13/15 | yes |
| phishing-2024.txt:142 | phishing-2024.txt:148 | 0.901734 | T | 11/15 | yes |
| phishing-2024.txt:142 | phishing-2024.txt:149 | 0.896552 | T | 13/15 | yes |
| phishing-2024.txt:142 | phishing-2024.txt:150 | 0.904348 | T | 10/15 | yes |
| phishing-2024.txt:142 | phishing-2024.txt:151 | 0.886364 | T | 17/15 | yes |
| phishing-2024.txt:143 | phishing-2024.txt:144 | 0.869081 | T | 19/20 | yes |
| phishing-2024.txt:143 | phishing-2024.txt:145 | 0.886364 | T | 12/20 | yes |
| phishing-2024.txt:143 | phishing-2024.txt:146 | 0.878873 | T | 15/20 | yes |
| phishing-2024.txt:143 | phishing-2024.txt:147 | 0.883853 | T | 13/20 | yes |
| phishing-2024.txt:143 | phishing-2024.txt:148 | 0.888889 | T | 11/20 | yes |
| phishing-2024.txt:143 | phishing-2024.txt:149 | 0.883853 | T | 13/20 | yes |
| phishing-2024.txt:143 | phishing-2024.txt:150 | 0.891429 | T | 10/20 | yes |
| phishing-2024.txt:143 | phishing-2024.txt:151 | 0.873950 | T | 16/19 | yes |
| phishing-2024.txt:144 | phishing-2024.txt:145 | 0.888889 | T | 12/19 | yes |
| phishing-2024.txt:144 | phishing-2024.txt:146 | 0.881356 | T | 15/19 | yes |
| phishing-2024.txt:144 | phishing-2024.txt:147 | 0.886364 | T | 13/19 | yes |
| phishing-2024.txt:144 | phishing-2024.txt:148 | 0.891429 | T | 11/19 | yes |
| phishing-2024.txt:144 | phishing-2024.txt:149 | 0.886364 | T | 13/19 | yes |
| phishing-2024.txt:144 | phishing-2024.txt:150 | 0.893983 | T | 10/19 | yes |
| phishing-2024.txt:144 | phishing-2024.txt:151 | 0.876404 | T | 17/19 | yes |
| phishing-2024.txt:145 | phishing-2024.txt:146 | 0.899135 | T | 15/12 | yes |
| phishing-2024.txt:145 | phishing-2024.txt:147 | 0.904348 | T | 13/12 | yes |
| phishing-2024.txt:145 | phishing-2024.txt:148 | 0.909621 | T | 11/12 | yes |
| phishing-2024.txt:145 | phishing-2024.txt:149 | 0.904348 | T | 13/12 | yes |
| phishing-2024.txt:145 | phishing-2024.txt:150 | 0.912281 | T | 10/12 | yes |
| phishing-2024.txt:145 | phishing-2024.txt:151 | 0.893983 | T | 17/12 | yes |
| phishing-2024.txt:146 | phishing-2024.txt:147 | 0.896552 | T | 13/15 | yes |
| phishing-2024.txt:146 | phishing-2024.txt:148 | 0.901734 | T | 11/15 | yes |
| phishing-2024.txt:146 | phishing-2024.txt:149 | 0.896552 | T | 13/15 | yes |
| phishing-2024.txt:146 | phishing-2024.txt:150 | 0.904348 | T | 10/15 | yes |
| phishing-2024.txt:146 | phishing-2024.txt:151 | 0.886364 | T | 17/15 | yes |
| phishing-2024.txt:147 | phishing-2024.txt:148 | 0.906977 | T | 11/13 | yes |
| phishing-2024.txt:147 | phishing-2024.txt:149 | 0.901734 | T | 13/13 | yes |
| phishing-2024.txt:147 | phishing-2024.txt:150 | 0.909621 | T | 10/13 | yes |
| phishing-2024.txt:147 | phishing-2024.txt:151 | 0.891429 | T | 17/13 | yes |
| phishing-2024.txt:148 | phishing-2024.txt:149 | 0.906977 | T | 13/11 | yes |
| phishing-2024.txt:148 | phishing-2024.txt:150 | 0.914956 | T | 10/11 | yes |
| phishing-2024.txt:148 | phishing-2024.txt:151 | 0.896552 | T | 17/11 | yes |
| phishing-2024.txt:149 | phishing-2024.txt:150 | 0.909621 | T | 10/13 | yes |
| phishing-2024.txt:149 | phishing-2024.txt:151 | 0.891429 | T | 17/13 | yes |
| phishing-2024.txt:150 | phishing-2024.txt:151 | 0.899135 | T | 17/10 | yes |
| phishing-2024.txt:163 | phishing-2024.txt:164 | 0.956204 | M | 1/1 | yes |
| phishing-2024.txt:170 | phishing-2024.txt:172 | 0.888889 | M | 1/1 | yes |
| phishing-2024.txt:171 | phishing-2024.txt:173 | 0.851240 | T | 4/4 | no |
| phishing-2024.txt:199 | phishing-2024.txt:200 | 0.885417 | T | 4/3 | no |
| phishing-2024.txt:204 | phishing-2024.txt:212 | 0.876404 | T | 3/4 | no |
| phishing-2024.txt:206 | phishing-2024.txt:211 | 0.857143 | T | 4/4 | no |
| phishing-2024.txt:209 | phishing-2024.txt:211 | 0.857143 | T | 4/4 | no |
| phishing-2024.txt:233 | phishing-2024.txt:315 | 0.866667 | T | 3/3 | no |
| phishing-2024.txt:237 | phishing-2024.txt:240 | 0.929204 | M | 2/2 | yes |
| phishing-2024.txt:237 | phishing-2024.txt:241 | 0.887931 | T | 3/2 | no |
| phishing-2024.txt:240 | phishing-2024.txt:241 | 0.955357 | M | 1/0 | no |
| phishing-2024.txt:247 | phishing-2024.txt:252 | 0.852071 | T | 8/7 | no |
| phishing-2024.txt:292 | phishing-2024.txt:297 | 0.871795 | M | 0/1 | yes |
| phishing-2024.txt:296 | phishing-2024.txt:297 | 0.871795 | M | 0/1 | yes |
| phishing-2024.txt:335 | phishing-2024.txt:341 | 0.853333 | T | 3/6 | yes |
| phishing-2024.txt:344 | phishing-2024.txt:348 | 0.986842 | M | 1/1 | no |
| phishing-2024.txt:347 | phishing-2024.txt:348 | 0.986842 | M | 1/1 | yes |
| phishing-2024.txt:360 | phishing-2024.txt:365 | 0.901235 | T | 2/2 | yes |
| phishing-2024.txt:392 | phishing-2024.txt:393 | 0.984466 | M | 2/2 | yes |
| phishing-2025.txt:10 | phishing-2025.txt:180 | 0.954248 | T | 2/5 | no |
| phishing-2025.txt:49 | phishing-2025.txt:51 | 0.980769 | M | 0/1 | yes |
| phishing-2025.txt:224 | phishing-2025.txt:225 | 0.967742 | M | 4/4 | no |
| phishing-2025.txt:268 | phishing-2025.txt:297 | 0.851852 | T | 4/4 | no |
| phishing-2025.txt:274 | phishing-2025.txt:279 | 1.000000 | W | 0/0 | yes |
| phishing-2025.txt:274 | phishing-2025.txt:281 | 1.000000 | W | 0/0 | yes |
| phishing-2025.txt:274 | phishing-2025.txt:282 | 1.000000 | W | 0/0 | yes |
| phishing-2025.txt:274 | phishing-2025.txt:283 | 1.000000 | W | 0/0 | yes |
| phishing-2025.txt:274 | phishing-2025.txt:287 | 1.000000 | W | 0/0 | yes |
| phishing-2025.txt:274 | phishing-2025.txt:289 | 1.000000 | W | 0/0 | yes |
| phishing-2025.txt:274 | phishing-2025.txt:291 | 1.000000 | W | 0/0 | yes |
| phishing-2025.txt:300 | phishing-2025.txt:330 | 0.901235 | T | 2/2 | no |
| phishing-2025.txt:318 | phishing-2025.txt:330 | 0.901235 | T | 2/2 | yes |
| phishing-2025.txt:331 | phishing-2025.txt:345 | 0.936170 | M | 1/1 | yes |
| phishing-2025.txt:368 | phishing-2025.txt:371 | 0.903226 | T | 4/0 | no |
| phishing-2025.txt:388 | phishing-2025.txt:392 | 0.863158 | T | 7/7 | yes |
| phishing-2025.txt:397 | phishing-2025.txt:416 | 0.862745 | T | 4/3 | no |

## Manual review priorities and readiness

Priority extraction review comprises 11 distinct records: phishing-2024.txt:385, phishing-2024.txt:386, phishing-2024.txt:53, phishing-2024.txt:67, phishing-2025.txt:104, phishing-2025.txt:132, phishing-2025.txt:260, phishing-2025.txt:262, phishing-2025.txt:396, phishing-2025.txt:413, phishing-2025.txt:421.

The complete 165-record duplicate-candidate queue is identified by the group/pair tables above and by `manual_review.duplicate_candidate_records` in the JSON. Review candidates before making any future merge, exclusion or independent-sample decision; no such decisions were made here. Previously documented date anomalies (2024 record 39, 2025 record 14), metadata gaps and the agreeing repeated Date headers in 2025 record 332 remain flagged in the original audit.

Next action: conduct a separate, controlled manual qualification pass on the 11 extraction records first, recording acceptance or unresolved fidelity concerns separately from source labels; then document duplicate-candidate handling before advancing to a finalized processing stage. Do not infer replacement labels or discard records from these diagnostics.

## Investigation limitations and implementation assessment

This is a systematic structural/text-difference review, not manual semantic authentication of 883 messages. Usability observations mean retained nonempty text, not verified meaning or collector-label correctness. No attachment content, embedded image text, remote images or links were inspected. Actual missing charsets cannot be reliably inferred from decoding success. Successful extraction cannot establish that a malformed source is complete. Header metadata can be missing or spoofed; hashed matches do not prove sender identity. Normalization discards formatting; shingle sets discard order and multiplicity. The review uses ordered edit diagnostics to qualify this limitation, not to relabel pairs.

No demonstrated ingestion defect requiring a change was found in these investigated records. Empty text for the linked-image email and plain-over-HTML selection in record 385 follow the documented policy. If higher-fidelity alternative selection is desired, propose a separate corrective/enhancement task with per-part provenance and synthetic regression tests before regenerating any dataset. That change was not performed here. No new tests were necessary to reproduce an implementation defect; the existing 12 synthetic tests all passed.

## Reproducibility, privacy and integrity

Run from the repository root in Windows CMD:

```bat
"%LOCALAPPDATA%\Python\pythoncore-3.13-64\python.exe" scripts\review_phase1_quality.py
"%LOCALAPPDATA%\Python\pythoncore-3.13-64\python.exe" -m unittest discover -s tests -v
```

The review utility reads existing fields, validates coverage/normalization/source labels, recomputes duplicate candidates and instruments only eligible inline text decoding. It does not modify the ingestion utility or dataset. The JSON companion contains per-part diagnostic counts, every candidate comparison, schema field names and before/after SHA-256 evidence.

Both originals, both intermediate/processed JSONL pairs (including the reproducibility run), and both local run summaries were hashed before and after: all eight files were unchanged. Original hashes also matched the recorded Phase 1 source hashes. All 883 processed rows matched normalization of their corresponding intermediate rows; all source labels and null validation decisions remained intact. All 11 targeted raw-message hashes matched the processed provenance, and re-extracted bodies matched intermediate text exactly. Python compilation and whitespace checks passed. No dependencies, commits, pushes or training were introduced. Reports expose no raw subjects, addresses, Message-IDs or bodies; existing comparison hashes are pseudonymous and still require controlled distribution.
